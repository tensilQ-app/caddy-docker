import tempfile
import unittest
from pathlib import Path

from build import platform_descriptor
from config import platforms


class PlatformsTest(unittest.TestCase):
    def parse(self, contents):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "platforms.txt"
            path.write_text(contents)
            return platforms(path)

    def test_default_and_optional_platforms(self):
        self.assertEqual(self.parse("linux/arm64\nlinux/amd64\n"), ["linux/amd64", "linux/arm64"])
        self.assertEqual(self.parse("linux/arm/v7 # ARMv7\n\nlinux/riscv64\n# linux/amd64\n"),
                         ["linux/arm/v7", "linux/riscv64"])

    def test_invalid_lists_fail_before_build(self):
        for contents, message in (
            ("# No platforms\n", "at least one platform"),
            ("linux/arm64\nlinux/arm64\n", "duplicate platform"),
            ("windows/amd64\n", "unsupported platform"),
            ("linux/arm\n", "unsupported platform"),
        ):
            with self.subTest(contents=contents), self.assertRaisesRegex(ValueError, message):
                self.parse(contents)

    def test_manifest_matching_preserves_arm_variants(self):
        def image(arch, variant=None):
            platform = {"os": "linux", "architecture": arch}
            if variant:
                platform["variant"] = variant
            return {"platform": platform}

        armv6, armv7, arm64 = image("arm", "v6"), image("arm", "v7"), image("arm64", "v8")
        index = {"manifests": [armv6, armv7, arm64, {"platform": {"os": "unknown", "architecture": "unknown"}}]}
        self.assertIs(platform_descriptor(index, "linux/arm/v6", "test"), armv6)
        self.assertIs(platform_descriptor(index, "linux/arm/v7", "test"), armv7)
        self.assertIs(platform_descriptor(index, "linux/arm64", "test"), arm64)
        with self.assertRaisesRegex(ValueError, "expected one manifest for linux/s390x, found 0"):
            platform_descriptor(index, "linux/s390x", "test")


if __name__ == "__main__":
    unittest.main()
