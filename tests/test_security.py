import unittest

from security import vulnerability_notes


class VulnerabilityNotesTest(unittest.TestCase):
    def test_reports_absent_findings_only_for_architectures_scanned_in_both_images(self):
        fixed = ("alpine", "busybox", "CVE-2026-101")
        still_present = ("gobinary", "example.org/module", "CVE-2026-102")
        new = ("gobinary", "example.org/module", "CVE-2026-103")
        removed_platform = ("alpine", "busybox", "CVE-2026-104")
        previous = {"linux/amd64": {fixed, still_present},
                    "linux/arm64": {fixed}, "linux/arm/v7": {removed_platform}}
        current = {"linux/amd64": {still_present, new}, "linux/arm64": set()}
        notes = "\n".join(vulnerability_notes(previous, current))
        self.assertIn("- `CVE-2026-101`", notes)
        for finding in [still_present, new, removed_platform]:
            self.assertNotIn(finding[2], notes)

    def test_first_build_does_not_claim_any_fixed_vulnerabilities(self):
        self.assertEqual(vulnerability_notes({}, {"linux/amd64": set()}), [])

    def test_no_public_message_for_unchanged_findings(self):
        image = {"linux/amd64": {("alpine", "busybox", "CVE-2026-101")}}
        self.assertEqual(vulnerability_notes(image, image), [])

    def test_omits_ids_still_present_in_another_package_or_architecture(self):
        amd64 = ("alpine", "libcrypto3", "CVE-2026-105")
        arm64 = ("gobinary", "example.org/module", "CVE-2026-105")
        previous = {"linux/amd64": {amd64}, "linux/arm64": set()}
        current = {"linux/amd64": set(), "linux/arm64": {arm64}}
        self.assertEqual(vulnerability_notes(previous, current), [])
