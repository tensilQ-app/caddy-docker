import copy
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from build import CORE_JSON_NOTICE, fingerprint, fingerprint_state, legacy_fingerprint, published_unchanged
from license_bundle import SOURCE_ARTIFACT
from registry import FINGERPRINT


class FingerprintTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        previous = Path.cwd()
        os.chdir(temp.name)
        self.addCleanup(os.chdir, previous)
        self.files = ["Dockerfile", ".dockerignore", ".github/workflows/build.yml",
                      "LICENSE", "license-policy.json", str(CORE_JSON_NOTICE),
                      "tests/Caddyfile", "scripts/build.py", "scripts/config.py",
                      "scripts/resolve.sh", "scripts/registry.py", "scripts/license_bundle.py",
                      "scripts/release_notes.py", "scripts/security.py", "scripts/retry_release.py",
                      ".build/info/go-modules.txt", ".build/info/go-version.txt", ".build/source/main.go"]
        for name in self.files:
            self.write(name, "original\n")
        self.parameters = ("builder@sha256:old", "runtime@sha256:old", 2,
                           ["linux/amd64", "linux/arm64"], "patch", "strict",
                           Path("tests/Caddyfile"), {"linux/amd64": [{"name": "musl", "version": "1"}]})
        # Calculate the pre-migration fingerprint independently.
        self.old = {name: hashlib.sha256(Path(name).read_bytes()).hexdigest() for name in self.files}
        self.old["parameters"] = self.state()["parameters"]
        self.old_fingerprint = hashlib.sha256(json.dumps(self.old, sort_keys=True).encode()).hexdigest()
        replaced = ["scripts/build.py", ".github/workflows/build.yml", "scripts/license_bundle.py", "scripts/security.py"]
        for name in replaced:
            self.write(name, "migration only\n")
        new = self.state()
        migration = {"replaced": {name: {"before": self.old[name], "after": new[name]} for name in replaced},
                     "removed": {name: self.old[name] for name in ("scripts/release_notes.py", "scripts/retry_release.py")}}
        self.write("scripts/fingerprint_compat.json", json.dumps(migration))

    def write(self, name, content):
        file = Path(name)
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(content)

    def state(self):
        return fingerprint_state(*self.parameters)

    def test_notes_and_tests_never_change_the_fingerprint(self):
        before = fingerprint(self.state())
        for name in ("scripts/release_notes.py", "tests/test_release_notes.py", "tests/test_fingerprint.py", "scripts/retry_release.py", "tests/test_retry_release.py"):
            self.write(name, "new metadata\n")
        self.assertEqual(before, fingerprint(self.state()))
        self.assertEqual(legacy_fingerprint(self.state()), self.old_fingerprint)

    def test_exact_migration_matches_old_fingerprint(self):
        self.assertNotEqual(fingerprint(self.state()), self.old_fingerprint)
        self.assertEqual(legacy_fingerprint(self.state()), self.old_fingerprint)

    def test_real_build_changes_are_not_hidden(self):
        for name in ("Dockerfile", "scripts/resolve.sh", "tests/Caddyfile", "scripts/security.py",
                     ".build/info/go-modules.txt", ".build/source/main.go", "license-policy.json"):
            with self.subTest(name=name):
                before = Path(name).read_text()
                try:
                    self.write(name, "actual build change\n")
                    self.assertNotEqual(legacy_fingerprint(self.state()), self.old_fingerprint)
                finally:
                    self.write(name, before)

    def test_future_build_or_workflow_edits_disable_migration(self):
        for name in ("scripts/build.py", ".github/workflows/build.yml", "scripts/license_bundle.py", "scripts/security.py"):
            with self.subTest(name=name):
                before = Path(name).read_text()
                try:
                    self.write(name, "future recipe change\n")
                    self.assertIsNone(legacy_fingerprint(self.state()))
                finally:
                    self.write(name, before)

    def test_base_go_and_apk_parameter_changes_are_not_hidden(self):
        for key, value in (("builder", "new"), ("runtime", "new"), ("major", 3),
                           ("platforms", ["linux/amd64"]), ("dependency_update", "minor"),
                           ("license_mode", "report"),
                           ("runtime_packages", {"linux/amd64": [{"name": "musl", "version": "2"}]})):
            with self.subTest(key=key):
                new = copy.deepcopy(self.state())
                new["parameters"][key] = value
                self.assertNotEqual(legacy_fingerprint(new), self.old_fingerprint)

    def test_registry_requires_matching_fingerprint_and_source(self):
        registry = Mock()
        registry.image = "ghcr.io/test/caddy-custom"
        registry.manifest.return_value = ("sha256:source", {})
        state = self.state()
        current = fingerprint(state)
        legacy = legacy_fingerprint(state)
        annotations = {FINGERPRINT: legacy, SOURCE_ARTIFACT: registry.image + ":source-release"}
        self.assertTrue(published_unchanged(registry, annotations, current, legacy))
        self.assertTrue(published_unchanged(registry, dict(annotations, **{FINGERPRINT: current}), current))
        self.assertFalse(published_unchanged(registry, {}, current, legacy))
        self.assertFalse(published_unchanged(registry, dict(annotations, **{FINGERPRINT: "different"}), current, legacy))
        self.assertFalse(published_unchanged(registry, {FINGERPRINT: legacy}, current, legacy))
        registry.manifest.return_value = None
        self.assertFalse(published_unchanged(registry, annotations, current, legacy))


if __name__ == "__main__":
    unittest.main()
