import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from release_notes import IMAGE_VERSION, RELEASE_MARKER, REVISION, prune_releases, release_body, vulnerability_notes


class ReleaseNotesTest(unittest.TestCase):
    def test_same_caddy_version_reports_real_module_and_notice_changes(self):
        with tempfile.TemporaryDirectory() as temp:
            old = Path(temp) / "old"
            new = Path(temp) / "new"
            for folder, version, notice in ((old, "v0.1.0", b"old"), (new, "v0.1.1", b"new")):
                folder.mkdir()
                (folder / "pins.tsv").write_text(f"example.org/plugin\texample.org/plugin\t{version}\n")
                (folder / "go-modules.txt").write_text(f"example.org/plugin {version}\n")
                (folder / "go-version.txt").write_text("go1.27.5\n")
                (folder / "xcaddy-version.txt").write_text("v0.4.5\n")
                with tarfile.open(folder / "notices.tar.gz", "w:gz") as archive:
                    member = tarfile.TarInfo("notices/plugin/NOTICE")
                    member.size = len(notice)
                    archive.addfile(member, io.BytesIO(notice))
            repository = "https://github.com/example/caddy"
            labels = {IMAGE_VERSION: "v2.11.9", REVISION: "a" * 40,
                      "io.github.caddy-custom.builder": "builder",
                      "org.opencontainers.image.base.name": "runtime"}
            metadata = {"VERSION": "v2.11.9", "REVISION": "b" * 40,
                        "BUILDER_IMAGE": "builder", "RUNTIME_IMAGE": "runtime",
                        "SOURCE_ARTIFACT": "example/caddy:source-build"}
            platforms = ["linux/amd64", "linux/arm64"]
            notes = release_body(repository, "example/caddy:build", new, metadata, platforms,
                                 (old, labels, platforms, "example/caddy:prior"))
            self.assertIn("example/caddy:prior", notes)
            self.assertIn("`example.org/plugin`: `v0.1.0` → `v0.1.1`", notes)
            self.assertIn("Bundled license and notice files changed", notes)
            self.assertNotIn("/compare/", notes)
            self.assertNotIn("`Caddy`: `v2.11.9` → `v2.11.9`", notes)

    def test_only_verified_changes_are_published(self):
        with tempfile.TemporaryDirectory() as temp:
            old, new = (Path(temp) / folder for folder in ("old", "new"))
            def fixture(folder, version, inventory=True):
                folder.mkdir()
                for name, content in {"pins.tsv": "", "go-modules.txt": "",
                                      "go-version.txt": "go1.27.5", "xcaddy-version.txt": "v0.4.5",
                                      "go-graph.txt": "unchanged"}.items():
                    (folder / name).write_text(content)
                with tarfile.open(folder / "notices.tar.gz", "w:gz") as archive:
                    if inventory:
                        for arch in ("amd64", "arm64"):
                            content = f"P:apk-tools\nV:{version if arch == 'amd64' else '1'}\n".encode()
                            member = tarfile.TarInfo(f"notices/inventory/{arch}/apk-installed")
                            member.size = len(content)
                            archive.addfile(member, io.BytesIO(content))
            fixture(old, "1")
            fixture(new, "2")
            labels = {IMAGE_VERSION: "v2.11.9", REVISION: "a" * 40,
                      "io.github.caddy-custom.builder": "builder"}
            metadata = {"VERSION": "v2.11.9", "REVISION": "b" * 40,
                        "BUILDER_IMAGE": "builder", "RUNTIME_IMAGE": "runtime",
                        "SOURCE_ARTIFACT": "example/caddy:source"}
            platforms = ["linux/amd64", "linux/arm64"]
            def render(previous):
                return release_body("https://github.com/example/caddy", "example/caddy:new",
                                    new, metadata, platforms, previous)
            notes = render((old, labels, platforms, "example/caddy:prior"))
            self.assertIn("### Alpine runtime package versions", notes)
            self.assertIn("`linux/amd64` `apk-tools`: `1` → `2`", notes)
            for text in ("### Build inputs", "### Go module versions", "### Caddy plugins",
                         "`linux/arm64` `apk-tools`", "/compare/", "Runtime base"):
                self.assertNotIn(text, notes)
            unchanged = render((new, labels, list(reversed(platforms)), "example/caddy:prior"))
            self.assertNotIn("## Changes", unchanged)
            self.assertNotIn("No changes", unchanged)
            self.assertNotIn("Compared with", unchanged)
            first = render(None)
            self.assertNotIn("## Changes", first)
            self.assertNotIn("first published", first)
            missing = Path(temp) / "missing"
            fixture(missing, "1", inventory=False)
            self.assertNotIn("## Changes", render((missing, labels, platforms, "example/caddy:prior")))

    def test_only_prior_managed_release_in_same_major_is_deleted(self):
        keep = "2.11.9-build.2.1"
        releases = [
            {"id": 1, "tag_name": "2.11.9-build.1.1", "body": RELEASE_MARKER},
            {"id": 2, "tag_name": keep, "body": RELEASE_MARKER},
            {"id": 3, "tag_name": "2.11.9-build.3.1", "body": "A manually written release."},
            {"id": 4, "tag_name": "3.0.0-build.1.1", "body": RELEASE_MARKER},
        ]
        command = Mock(return_value=json.dumps([releases]))
        with patch.dict(os.environ, {"GITHUB_REPOSITORY": "example/caddy"}):
            prune_releases(command, 2, keep)
        self.assertEqual(command.call_count, 2)
        command.assert_called_with("gh", "api", "--method", "DELETE",
                                   "repos/example/caddy/releases/1", "--silent")


class VulnerabilityNotesTest(unittest.TestCase):
    def test_reports_absent_findings_only_for_architectures_scanned_in_both_images(self):
        fixed = ("alpine", "busybox", "CVE-2026-0101")
        still_present = ("gobinary", "example.org/module", "CVE-2026-0102")
        new = ("gobinary", "example.org/module", "CVE-2026-0103")
        removed_platform = ("alpine", "busybox", "CVE-2026-0104")
        previous = {"linux/amd64": {fixed, still_present},
                    "linux/arm64": {fixed}, "linux/arm/v7": {removed_platform}}
        current = {"linux/amd64": {still_present, new}, "linux/arm64": set()}
        notes = "\n".join(vulnerability_notes(previous, current))
        self.assertIn("- `CVE-2026-0101`", notes)
        for finding in [still_present, new, removed_platform]:
            self.assertNotIn(finding[2], notes)

    def test_first_build_does_not_claim_any_fixed_vulnerabilities(self):
        self.assertEqual(vulnerability_notes({}, {"linux/amd64": set()}), [])

    def test_no_public_message_for_unchanged_findings(self):
        image = {"linux/amd64": {("alpine", "busybox", "CVE-2026-0101")}}
        self.assertEqual(vulnerability_notes(image, image), [])

    def test_omits_ids_still_present_in_another_package_or_architecture(self):
        amd64 = ("alpine", "libcrypto3", "CVE-2026-0105")
        arm64 = ("gobinary", "example.org/module", "CVE-2026-0105")
        previous = {"linux/amd64": {amd64}, "linux/arm64": set()}
        current = {"linux/amd64": set(), "linux/arm64": {arm64}}
        self.assertEqual(vulnerability_notes(previous, current), [])

    def test_only_cve_identifiers_are_published(self):
        fixed = {("gobinary", "example.org/module", "GHSA-abcd-efgh-ijkl"),
                 ("alpine", "busybox", "CVE-2026-01234")}
        notes = "\n".join(vulnerability_notes({"linux/amd64": fixed}, {"linux/amd64": set()}))
        self.assertIn("## Resolved CVEs", notes)
        self.assertIn("CVE-2026-01234", notes)
        self.assertNotIn("GHSA-", notes)
