import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from license_bundle import (alpine_checksums, enforce_license_policy, get_notices,
                            json_stream, license_evidence, read_build_info)


class LicenseBundleTest(unittest.TestCase):
    def test_read_exact_build_dependencies(self):
        version, modules = read_build_info(
            "caddy: go1.27.5\n\tmod\tcaddy\t(devel)\t\n\tdep\texample.org/test\tv1.1.0\th1:test\n")
        self.assertEqual(version, "go1.27.5")
        self.assertEqual(modules, {"example.org/test@v1.1.0": "h1:test"})
        with self.assertRaisesRegex(ValueError, "replacement"):
            read_build_info("caddy: go1.27.5\n\t=>\t./local\n")
        with self.assertRaisesRegex(ValueError, "lacks a Go source checksum"):
            read_build_info("caddy: go1.27.5\n\tdep\texample.org/test\tv1.1.0\n")

    def test_alpine_checksums_require_verified_distfiles(self):
        digest = "a" * 128
        self.assertEqual(alpine_checksums(f'sha512sums="\n{digest}  upstream.tar.gz\n"'),
                         {"upstream.tar.gz": digest})
        with self.assertRaisesRegex(ValueError, "SHA-512"):
            alpine_checksums('source="https://example.org/unverified.tar.gz"\n')
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            alpine_checksums(f'sha512sums="\n{digest}  ../upstream.tar.gz\n"')

    def test_keep_nested_notices_and_skip_source_files_named_license(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            with zipfile.ZipFile(path / "module.zip", "w") as archive:
                archive.writestr("mod/LICENSE", "license")
                archive.writestr("mod/sub/NOTICE", "notice")
                archive.writestr("mod/license.go", "package mod")
            self.assertEqual(get_notices(path / "module.zip", path / "notices"), 2)
            self.assertEqual((path / "notices/mod/sub/NOTICE").read_text(), "notice")
            self.assertFalse((path / "notices/mod/license.go").exists())

    def test_reviewed_material_accepts_version_updates_and_blocks_unreviewed_terms(self):
        with tempfile.TemporaryDirectory() as directory:
            audit = Path(directory)
            inventory = audit / "notices/inventory"
            inventory.mkdir(parents=True)
            (inventory / "alpines.json").write_text("{}")
            (audit / "notices/go-toolchains").mkdir()
            policy = audit / "policy.json"

            def set_module(module, version, terms, extra_terms=None):
                key = f"{module}@{version}"
                package = audit / "notices/go-modules" / key
                package.mkdir(parents=True, exist_ok=True)
                (package / "LICENSE").write_text(terms)
                if extra_terms:
                    (package / "TERMS.md").write_text(extra_terms)
                (inventory / "build.json").write_text(json.dumps({"go_modules": {key: "h1:test"}}))

            set_module("example.org/mod", "v1.0.0", "Reviewed terms")
            (component, _, fingerprint), = license_evidence(audit)
            policy.write_text(json.dumps({component: [fingerprint]}))
            set_module("example.org/mod", "v1.0.1", "Reviewed terms")
            enforce_license_policy(audit, policy)
            set_module("example.org/mod", "v1.0.1", "Reviewed terms", "Redistribution prohibited")
            with self.assertRaisesRegex(ValueError, "example.org/mod@v1.0.1"):
                enforce_license_policy(audit, policy)
            set_module("example.org/other", "v1.0.0", "Reviewed terms")
            with self.assertRaisesRegex(ValueError, "example.org/other@v1.0.0"):
                enforce_license_policy(audit, policy)

    def test_parse_go_download_json_stream(self):
        self.assertEqual(list(json_stream('{"Path":"a"}\n{"Path":"b"}\n')), [{"Path": "a"}, {"Path": "b"}])


if __name__ == "__main__":
    unittest.main()
