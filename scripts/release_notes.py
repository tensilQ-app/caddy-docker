"""Describe each image against the build previously published under its major tag."""

import hashlib
import json
import os
import re
import subprocess
import tarfile
from pathlib import Path

from license_bundle import SOURCE_ARTIFACT


IMAGE_VERSION = "org.opencontainers.image.version"
CADDY_VERSION = "io.github.caddy-custom.caddy-version"
REVISION = "org.opencontainers.image.revision"
BUILDER = "io.github.caddy-custom.builder"
RUNTIME = "org.opencontainers.image.base.name"
RELEASE_MARKER = "<!-- caddy-docker:managed-image-release -->"


def public_platforms(index, platform_name):
    return {platform_name(item.get("platform") or {}): item["digest"]
            for item in index.get("manifests", [])
            if (item.get("platform") or {}).get("os") == "linux"}


def read_previous(command, registry, previous, platform_name, directory):
    if not previous:
        return None
    digest, index = previous
    platforms = public_platforms(index, platform_name)
    if not platforms:
        raise ValueError("The previous image index has no Linux image")
    selected = min(platforms, key=lambda name: (name != "linux/amd64", name))
    reference = f"{registry.image}@{platforms[selected]}"
    container = command("docker", "create", "--platform", selected, reference, capture=True).splitlines()[-1]
    try:
        labels = json.loads(command("docker", "inspect", "--format", "{{json .Config.Labels}}",
                                    container, capture=True))
        directory.mkdir()
        command("docker", "cp", f"{container}:/usr/share/caddy-custom/.", str(directory))
    finally:
        command("docker", "rm", container)
    source = index.get("annotations", {}).get(SOURCE_ARTIFACT, "")
    tag = source.removeprefix(f"{registry.image}:source-")
    reference = f"{registry.image}:{tag}" if source.startswith(f"{registry.image}:source-") else f"{registry.image}@{digest}"
    return directory, labels, sorted(platforms), reference


def pins(directory):
    return {name: version for name, _, version in
            (line.split("\t") for line in (directory / "pins.tsv").read_text().splitlines())
            if name != "-"}


def dependencies(directory):
    return dict(line.split(" ", 1) for line in (directory / "go-modules.txt").read_text().splitlines() if " " in line)


def legal_material(directory):
    with tarfile.open(directory / "notices.tar.gz", "r:gz") as archive:
        return {member.name: hashlib.file_digest(archive.extractfile(member), "sha256").hexdigest()
                for member in archive if member.isfile()
                and not member.name.startswith("notices/inventory/")
                and not member.name.endswith("/APKBUILD")}


def changes(before, after):
    return [f"- `{name}`: `{before.get(name, 'absent')}` → `{after.get(name, 'absent')}`"
            for name in sorted(before.keys() | after.keys()) if before.get(name) != after.get(name)]


def runtime_packages(directory, platform):
    """Read the audited final runtime APK inventory, not the inherited stock layers."""
    tag = platform.removeprefix("linux/").replace("/", "-")
    with tarfile.open(directory / "notices.tar.gz", "r:gz") as archive:
        try:
            member = archive.getmember(f"notices/inventory/{tag}/apk-installed")
        except KeyError:
            return None  # Older releases may not have comparable evidence.
        if not member.isfile():
            raise ValueError(f"Invalid APK inventory for {platform}")
        records = archive.extractfile(member).read().decode().strip().split("\n\n")
    packages = {}
    for record in records:
        fields = {line[0]: line[2:] for line in record.splitlines()
                  if len(line) > 1 and line[1] == ":"}
        if not fields.get("P") or not fields.get("V") or fields["P"] in packages:
            raise ValueError(f"Invalid APK package identity for {platform}")
        packages[fields["P"]] = fields["V"]
    return packages


def release_body(repository, image, current, metadata, platforms, previous):
    details = [f"Image: `{image}`", f"Caddy: `{metadata['VERSION']}`",
               "Platforms: " + ", ".join(f"`{platform}`" for platform in sorted(platforms)),
               f"Source and notices: `{metadata['SOURCE_ARTIFACT']}`"]
    lines = [RELEASE_MARKER, "", "## Image", "", *(f"- {line}" for line in details)]
    if not previous:
        return "\n".join(lines) + "\n"

    old, labels, old_platforms, previous_image = previous
    before = {
        "Caddy": labels.get(CADDY_VERSION) or labels.get(IMAGE_VERSION),
        "Go": (old / "go-version.txt").read_text().strip(),
        "xcaddy": (old / "xcaddy-version.txt").read_text().strip(),
        "Builder base": labels.get(BUILDER),
        "Runtime base": labels.get(RUNTIME),
        "Platforms": ", ".join(sorted(old_platforms)),
    }
    after = {
        "Caddy": metadata["VERSION"],
        "Go": (current / "go-version.txt").read_text().strip(),
        "xcaddy": (current / "xcaddy-version.txt").read_text().strip(),
        "Builder base": metadata["BUILDER_IMAGE"],
        "Runtime base": metadata["RUNTIME_IMAGE"],
        "Platforms": ", ".join(sorted(platforms)),
    }
    # A revision alone is not evidence of an image change. Missing old labels
    # are likewise not evidence that an input was added.
    before = {k: v for k, v in before.items() if v and v != "unknown"}
    inputs = changes(before, {k: after[k] for k in before})
    if legal_material(old) != legal_material(current):
        inputs.append("- Bundled license and notice files changed. See the source and notices reference above.")
    plugins = changes(pins(old), pins(current))
    modules = changes(dependencies(old), dependencies(current))
    if not modules and (old / "go-graph.txt").read_bytes() != (current / "go-graph.txt").read_bytes():
        inputs.append("- The resolved Go dependency graph changed with the same selected module versions.")
    apk_changes = []
    for platform in sorted(set(old_platforms) & set(platforms)):
        old_apks, new_apks = runtime_packages(old, platform), runtime_packages(current, platform)
        if old_apks is not None and new_apks is not None:
            apk_changes.extend(f"- `{platform}` {entry[2:]}" for entry in changes(old_apks, new_apks))
    sections = [(title, entries) for title, entries in (
        ("Build inputs", inputs), ("Caddy plugins", plugins),
        ("Go module versions", modules), ("Alpine runtime package versions", apk_changes)) if entries]
    if sections:
        lines += ["", "## Changes", "", f"Compared with `{previous_image}`."]
        for title, entries in sections:
            lines += ["", f"### {title}", "", *entries]
    return "\n".join(lines) + "\n"


def vulnerability_notes(previous, current):
    comparable = previous.keys() & current.keys()
    before = {identifier for platform in comparable for _, _, identifier in previous[platform]}
    remaining = {identifier for findings in current.values() for _, _, identifier in findings}
    resolved = sorted(identifier for identifier in before - remaining
                      if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", identifier))
    if not resolved:
        return []
    return ["", "## Resolved CVEs", "", *(f"- `{identifier}`" for identifier in resolved)]


def publish_release(command, tag, notes, latest):
    command("gh", "release", "create", tag, "--repo", os.environ["GITHUB_REPOSITORY"],
            "--target", os.environ["REVISION"], "--title", f"Caddy image {tag}", "--notes-file", str(notes),
            f"--latest={str(latest).lower()}")


def prune_releases(command, major, keep):
    if not keep:
        return
    endpoint = f"repos/{os.environ['GITHUB_REPOSITORY']}/releases"
    pages = json.loads(command("gh", "api", "--paginate", "--slurp", f"{endpoint}?per_page=100", capture=True))
    releases = [release for page in pages for release in page]
    if not any(r["tag_name"] == keep and RELEASE_MARKER in (r["body"] or "") for r in releases):
        return
    for release in releases:
        tag = release["tag_name"]
        if (tag != keep and re.fullmatch(rf"{major}\.\d+\.\d+-build\.\d+\.\d+", tag)
                and RELEASE_MARKER in (release["body"] or "")):
            command("gh", "api", "--method", "DELETE", f"{endpoint}/{release['id']}", "--silent")
