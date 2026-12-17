import unittest
from datetime import datetime, timedelta, timezone

from retry_release import ALPINE_PENDING, RETRY_RUN_NAME, decide


class RetryReleaseTest(unittest.TestCase):
    now = datetime(2026, 12, 17, 18, tzinfo=timezone.utc)

    def decision(self, history, log):
        runs, jobs_by_run = [], {}
        for run_id, (hours, kind) in enumerate(history, 1):
            retry = kind != "original"
            ran = kind != "skipped"
            ended = (self.now - timedelta(hours=hours)).isoformat()
            jobs_by_run[run_id] = [{
                "name": "Caddy 2", "conclusion": "failure" if ran else "skipped",
                "steps": [{"name": "Build, test and publish the OCI index with its source bundle",
                           "conclusion": "failure"}],
            }]
            runs.append({"id": run_id, "status": "completed",
                         "display_title": RETRY_RUN_NAME if retry else "Build Caddy",
                         "conclusion": "failure" if ran else "success",
                         "updated_at": ended, "created_at": ended})
        return decide(runs, lambda run: jobs_by_run[run["id"]], lambda job: log, self.now)[0]

    def test_recognized_package_failure_waits_two_hours_and_skips_probe_history(self):
        marker = "2026-12-17T15:59:00.000Z " + ALPINE_PENDING
        self.assertFalse(self.decision([(1.9, "original")], marker))
        self.assertTrue(self.decision([(1, "skipped"), (2.1, "original")], marker))

    def test_first_retry_can_retry_but_second_exhausts_budget(self):
        timeout = "TLS handshake timeout"
        self.assertTrue(self.decision([(2.2, "retry"), (5, "original")], timeout))
        self.assertFalse(self.decision([(2.1, "retry"), (5, "retry"), (8, "original")], timeout))
        self.assertFalse(self.decision([(25, "original")], timeout))

    def test_license_and_generic_security_failures_are_not_retried(self):
        self.assertFalse(self.decision([(4, "original")], "ValueError: Trivy candidate failed"))
        self.assertFalse(self.decision([(4, "original")], "TLS handshake timeout\nValueError: Unreviewed license material"))
