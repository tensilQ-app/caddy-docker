"""Scan Caddy images and compare findings from one Trivy database snapshot."""

from dataclasses import dataclass
import json
import subprocess
import sys
from pathlib import Path

from retry_release import ALPINE_PENDING

TRIVY = "aquasec/trivy:0.76.1"
REPORTS = Path(".build/security")
SEVERITY = {"HIGH": 1, "CRITICAL": 2}


@dataclass
class Scan:
    findings: set
    fixable: dict


def trivy(command, *args):
    command("docker", "run", "--rm",
            "-v", "/var/run/docker.sock:/var/run/docker.sock",
            "-v", f"{REPORTS.resolve()}:/work", TRIVY,
            "image", "--cache-dir", "/work/cache", *args)


def download_database(command):
    REPORTS.mkdir(parents=True, exist_ok=True)
    trivy(command, "--download-db-only")


def scan_image(command, image, platform, label):
    name = f"{label}-{platform.replace('/', '-')}.json"
    trivy(command, "--image-src", "docker", "--scanners", "vuln", "--skip-db-update",
          "--format", "json", "--output", f"/work/{name}", image)
    results = json.loads((REPORTS / name).read_text())["Results"]
    scanned = {entry.get("Type") for entry in results if entry.get("Packages")}
    if not {"alpine", "gobinary"} <= scanned:
        raise ValueError(f"{platform}: Trivy did not inventory both Alpine packages and the Go binary")
    findings = {(entry["Type"], item["PkgName"], item["VulnerabilityID"])
                for entry in results for item in entry.get("Vulnerabilities") or []}
    gate_report = f"gate-{name}"
    trivy(command, "--image-src", "docker", "--scanners", "vuln", "--skip-db-update",
          "--ignore-unfixed", "--severity", "HIGH,CRITICAL",
          "--format", "json", "--output", f"/work/{gate_report}", image)
    filtered = json.loads((REPORTS / gate_report).read_text()).get("Results") or []
    fixable = {}
    for entry in filtered:
        for item in entry.get("Vulnerabilities") or []:
            key = (entry["Type"], item["PkgName"], item["VulnerabilityID"])
            fixable[key] = max(fixable.get(key, 0), SEVERITY[item["Severity"]])
    return Scan(findings, fixable)


def scan_platforms(command, images, label):
    results, failed = {}, []
    for platform, image in sorted(images.items()):
        try:
            results[platform] = scan_image(command, image, platform, label)
        except (subprocess.CalledProcessError, ValueError) as error:
            print(f"::error::Trivy {label} {platform}: {error}", flush=True)
            failed.append(platform)
    if failed:
        raise ValueError(f"Trivy {label} failed on {', '.join(failed)}")
    return results


def security_regressions(previous, current):
    regressions = []
    for platform, scan in sorted(current.items()):
        old = previous[platform].fixable if platform in previous else {}
        for finding, severity in sorted(scan.fixable.items()):
            if severity > old.get(finding, 0):
                regressions.append((platform, finding, severity))
    return regressions


def enforce_security(previous, current, *, release=False):
    regressions = security_regressions(previous, current)
    for platform, (ecosystem, package, vulnerability), severity in regressions:
        level = next(name for name, rank in SEVERITY.items() if rank == severity)
        print(f"::error::Trivy {platform}: {vulnerability} {level} in {package} ({ecosystem})", flush=True)
    if not regressions:
        return
    if release and all(finding[0] == "alpine" for _, finding, _ in regressions):
        print(ALPINE_PENDING, flush=True)
    platforms = ", ".join(sorted({platform for platform, _, _ in regressions}))
    message = "new or worsened fixable vulnerabilities" if release else "fixable vulnerabilities"
    raise ValueError(f"Trivy found {message} on {platforms}")


def pull_platforms(command, image, platforms):
    references = {}
    for platform, digest in sorted(platforms.items()):
        reference = f"{image}@{digest}"
        command("docker", "pull", "--platform", platform, reference)
        references[platform] = reference
    return references


def vulnerability_notes(previous, current):
    lines = ["", "## Vulnerabilities", ""]
    common = sorted(previous.keys() & current.keys())
    if not common:
        return [
            *lines, "Trivy scanned the new image. A comparable previous image was unavailable.",
        ]
    removed = {}
    for platform in common:
        for finding in previous[platform] - current[platform]:
            removed.setdefault(finding, []).append(platform)
    lines.append("Compared with the previous image using the same Trivy database snapshot.")
    if removed:
        lines += ["", "### No longer detected in the new image", "", "| Vulnerability | Component | Architectures |",
                  "| --- | --- | --- |"]
        for (ecosystem, package, vulnerability), platforms in sorted(removed.items()):
            lines.append(f"| `{vulnerability}` | `{package}` ({ecosystem}) | {', '.join(platforms)} |")
    else:
        lines += ["", "Trivy detected no removed vulnerabilities on the compared architectures."]
    return lines


def scan_published():
    from build import command, platform_name, summary
    from config import config
    from registry import Registry
    from release_notes import public_platforms

    registry = Registry()
    download_database(command)
    failures = []
    for major in config()["caddy_major_versions"]:
        published = registry.manifest(str(major), missing_ok=True)
        if not published:
            summary(f"No published Caddy {major} image to scan.")
            continue
        digest, index = published
        platforms = public_platforms(index, platform_name)
        if not platforms:
            raise ValueError(f"Caddy {major} has no published Linux platforms")
        summary(f"Scanning `{registry.image}:{major}` at `{digest}` on {', '.join(sorted(platforms))}.")
        try:
            images = pull_platforms(command, registry.image, platforms)
            results = scan_platforms(command, images, f"published-{major}")
            enforce_security({}, results)
        except (subprocess.CalledProcessError, ValueError):
            failures.append(str(major))
    if failures:
        raise ValueError(f"Published image scan failed for Caddy {', '.join(failures)}")


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise SystemExit("Usage: python3 scripts/security.py")
    scan_published()
