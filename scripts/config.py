import json
import os
import re
import sys
import tomllib
from pathlib import Path


def config():
    with open("build.toml", "rb") as file:
        settings = tomllib.load(file)
    majors = settings["caddy_major_versions"]
    default = settings["caddy_default_major"]
    if not majors or any(type(m) is not int or not 2 <= m <= 999 for m in majors):
        raise ValueError("caddy_major_versions must contain major numbers >= 2")
    if len(set(majors)) != len(majors) or type(default) is not int or default not in majors:
        raise ValueError("major versions must be unique and include caddy_default_major")
    if settings["license_mode"] not in {"strict", "report"}:
        raise ValueError("license_mode must be strict or report")
    if settings["dependency_update"] not in {"none", "patch", "minor"}:
        raise ValueError("dependency_update must be none, patch or minor")
    if not re.fullmatch(r"[a-z0-9][a-z0-9./_-]+", settings["caddy_image"]):
        raise ValueError("caddy_image must name a repository without a tag or digest")
    for key in ("retention_days", "retention_min_builds", "retention_untagged_days"):
        if type(settings[key]) is not int or settings[key] < 1:
            raise ValueError(f"{key} must be a positive integer")
    if type(settings["cleanup_enabled"]) is not bool:
        raise ValueError("cleanup_enabled must be a boolean")
    return settings


def license_mode(settings):
    return "report" if os.environ.get("REPORT_ONLY") == "true" else settings["license_mode"]


def platforms(source=Path("platforms.txt")):
    supported = {"linux/amd64", "linux/arm64", "linux/arm/v6", "linux/arm/v7",
                 "linux/ppc64le", "linux/riscv64", "linux/s390x"}
    selected = set()
    for line_number, raw in enumerate(source.read_text().splitlines(), 1):
        platform = raw.split("#", 1)[0].strip()
        if not platform:
            continue
        if platform not in supported:
            raise ValueError(f"{source}:{line_number}: unsupported platform {platform!r}; "
                             f"choose from {', '.join(sorted(supported))}")
        if platform in selected:
            raise ValueError(f"{source}:{line_number}: duplicate platform {platform!r}")
        selected.add(platform)
    if not selected:
        raise ValueError(f"{source}: at least one platform must be enabled")
    return sorted(selected)


def override(stem, major, suffix):
    candidate = Path(f"{stem}-{major}{suffix}")
    return candidate if candidate.is_file() else Path(f"{stem}{suffix}")


def plugins(major):
    source = override("modules", major, ".txt")
    seen = set()
    for line_number, raw in enumerate(source.read_text().splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        package, separator, query = line.partition("@")
        parts = package.split("/")
        if (len(parts) < 2 or "." not in parts[0]
                or parts[0].startswith((".", "-"))
                or any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._~+!-]*", part) for part in parts)
                or (separator and (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/+~-]*", query)
                                   or query == "none" or ".." in query))
                or package in seen):
            raise ValueError(f"{source}:{line_number}: invalid or duplicate Go package: {line!r}")
        seen.add(package)
        yield line


if __name__ == "__main__":
    if sys.argv[1] == "matrix":
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            settings = config()
            print("majors=" + json.dumps(settings["caddy_major_versions"]), file=output)
            print("license_mode=" + license_mode(settings), file=output)
    elif sys.argv[1] == "plugins":
        for plugin in plugins(int(sys.argv[2])):
            print(plugin)
