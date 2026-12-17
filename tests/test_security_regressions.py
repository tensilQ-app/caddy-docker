import unittest

from security import Scan, security_regressions


class SecurityRegressionsTest(unittest.TestCase):
    def test_existing_finding_can_remain_while_another_is_fixed(self):
        retained = ("alpine", "busybox", "CVE-2026-200")
        removed = ("alpine", "openssl", "CVE-2026-201")
        old = {"linux/amd64": Scan({retained, removed}, {retained: 1, removed: 2})}
        new = {"linux/amd64": Scan({retained}, {retained: 1})}
        self.assertEqual(security_regressions(old, new), [])

    def test_increased_severity_and_new_architecture_block(self):
        finding = ("alpine", "busybox", "CVE-2026-200")
        old = {"linux/amd64": Scan({finding}, {finding: 1})}
        new = {"linux/amd64": Scan({finding}, {finding: 2}),
               "linux/arm64": Scan({finding}, {finding: 1})}
        self.assertEqual(security_regressions(old, new),
                         [("linux/amd64", finding, 2), ("linux/arm64", finding, 1)])

    def test_newly_fixable_finding_blocks_on_same_architecture(self):
        finding = ("alpine", "busybox", "CVE-2026-200")
        old = {"linux/amd64": Scan({finding}, {})}
        new = {"linux/amd64": Scan({finding}, {finding: 1})}
        self.assertEqual(security_regressions(old, new), [("linux/amd64", finding, 1)])
