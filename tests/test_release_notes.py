import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from release_notes import IMAGE_VERSION, RELEASE_MARKER, REVISION, prune_releases, release_body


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
            self.assertIn(f"{repository}/compare/{'a' * 40}...{'b' * 40}", notes)
            self.assertNotIn("`Caddy`: `v2.11.9` → `v2.11.9`", notes)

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
