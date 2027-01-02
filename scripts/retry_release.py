"""Decide whether the hourly schedule should retry a failed Caddy build."""

import json
import os
import re
import subprocess
from datetime import datetime, timedelta, timezone


RETRY_RUN_NAME = "Build Caddy (automatic retry check)"
MAX_RETRIES = 2
MIN_DELAY = timedelta(hours=2)
WINDOW = timedelta(hours=24)
ALPINE_PENDING = "CADDY_RETRY_REASON=alpine-security-packages"
BUILD_STEPS = {
    "Resolve inputs and check the published fingerprint",
    "Build, test and publish the OCI index with its source bundle",
    "Install OCI copy utility",
}
TEMPORARY = re.compile(
    r"(?im)^.*(?:HTTP Error (?:429|500|502|503|504)\b|"
    r"\b(?:429 Too Many Requests|500 Internal Server Error|502 Bad Gateway|503 Service Unavailable|504 Gateway Timeout)\b|"
    r"\b(?:TLS handshake timeout|i/o timeout|temporary failure in name resolution|"
    r"connection reset by peer|server closed idle connection)\b)"
)


def api(endpoint, *args):
    # Only job logs need this flag. Bytes are captured in Python, not rendered
    # on a terminal, and ANSI formatting is removed before classification.
    options = ["--allow-escape-sequences"] if re.search(r"/jobs/[0-9]+/logs$", endpoint) else []
    return subprocess.check_output(["gh", "api", *options, "--method", "GET", endpoint, *args], text=True)


def plain_log(log):
    return re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", log)


def retryable(log):
    log = plain_log(log)
    if re.search(r"(?m)ValueError: (?:Unreviewed license material|.*unexpected Caddy|.*did not register|.*smoke endpoint)", log):
        return False
    if re.search(r"(?m)^(?:\S+ )?(?:##\[warning\])?" + re.escape(ALPINE_PENDING) + r"\s*$", log):
        return True
    return TEMPORARY.search(log) is not None


def decide(runs, jobs_for, log_for, now):
    retries = 0
    latest = None
    last_failures = None
    for run in runs:
        if run["status"] != "completed":
            return False, "A newer build is still running."
        retry = run["display_title"] == RETRY_RUN_NAME
        jobs = jobs_for(run)
        builds = [job for job in jobs if job["name"].startswith("Caddy ") and job["conclusion"] != "skipped"]
        if retry and not builds:
            # A failed coordinator has not consumed a build attempt. Its own
            # failure is alerted separately; inspect the previous real build.
            continue
        if latest is None:
            latest = run
            last_failures = [job for job in builds if job["conclusion"] == "failure"]
            if latest["conclusion"] != "failure" or not last_failures:
                return False, "The latest build does not need an automatic retry."
            if any(job["conclusion"] not in {"failure", "success"} for job in builds):
                return False, "The latest build has an unclassified outcome."
        if retry:
            retries += 1
            if retries == MAX_RETRIES:
                return False, "Both automatic attempts have already run."
            continue
        if now - datetime.fromisoformat(run["created_at"]) >= WINDOW:
            return False, "The original build is outside the 24-hour retry window."
        if now - datetime.fromisoformat(latest["updated_at"]) < MIN_DELAY:
            return False, "The last attempt finished less than two hours ago."
        for job in last_failures:
            failed_steps = {step["name"] for step in job.get("steps") or [] if step["conclusion"] == "failure"}
            if not failed_steps or not failed_steps <= BUILD_STEPS or not retryable(log_for(job)):
                return False, f"{job['name']} did not report a recognized temporary failure."
        return True, f"Retrying build {latest['id']} (automatic attempt {retries + 1} of {MAX_RETRIES})."
    return False, "No original build was found in the retry window."


def main():
    repository = os.environ["GITHUB_REPOSITORY"]
    run_id = int(os.environ["GITHUB_RUN_ID"])
    sha = os.environ["GITHUB_SHA"]
    endpoint = f"repos/{repository}/actions"
    now = datetime.now(timezone.utc)
    since = (now - WINDOW).strftime("%Y-%m-%dT%H:%M:%SZ")
    result = json.loads(api(f"{endpoint}/workflows/build.yml/runs", "-f", f"head_sha={sha}",
                            "-f", f"created=>={since}", "-f", "per_page=100"))
    runs = [run for run in result["workflow_runs"] if run["id"] < run_id and run["head_sha"] == sha]

    def jobs_for(run):
        url = f"{endpoint}/runs/{run['id']}/jobs?per_page=100"
        pages = json.loads(api(url, "--paginate", "--slurp"))
        return [job for page in pages for job in page["jobs"]]

    allowed, reason = decide(runs, jobs_for, lambda job: api(f"{endpoint}/jobs/{job['id']}/logs"), now)
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        print(f"build={str(allowed).lower()}", file=output)
    print(reason)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
        print(reason, file=summary)


if __name__ == "__main__":
    main()
