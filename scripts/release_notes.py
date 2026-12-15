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


def read_previous(command, registry, major, platform_name, directory):
    previous = registry.manifest(str(major), missing_ok=True)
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


def release_body(repository, image, current, metadata, platforms, previous):
    details = [f"Image: `{image}`", f"Caddy: `{metadata['VERSION']}`",
               "Platforms: " + ", ".join(f"`{platform}`" for platform in sorted(platforms)),
               f"Source and notices: `{metadata['SOURCE_ARTIFACT']}`"]
    lines = [RELEASE_MARKER, "", "## Image", "", *(f"- {line}" for line in details)]
    if not previous:
        return "\n".join([*lines, "", "This is the first published build for this major."]) + "\n"

    old, labels, old_platforms, previous_image = previous
    lines += ["", "## Changes", "", f"Compared with `{previous_image}`.", ""]
    before = {
        "Caddy": labels.get(CADDY_VERSION) or labels.get(IMAGE_VERSION, "unknown"),
        "Go": (old / "go-version.txt").read_text().strip(),
        "xcaddy": (old / "xcaddy-version.txt").read_text().strip(),
        "Builder base": labels.get(BUILDER, "unknown"),
        "Runtime base": labels.get(RUNTIME, "unknown"),
        "Platforms": ", ".join(old_platforms),
    }
    after = {
        "Caddy": metadata["VERSION"],
        "Go": (current / "go-version.txt").read_text().strip(),
        "xcaddy": (current / "xcaddy-version.txt").read_text().strip(),
        "Builder base": metadata["BUILDER_IMAGE"],
        "Runtime base": metadata["RUNTIME_IMAGE"],
        "Platforms": ", ".join(sorted(platforms)),
    }
    inputs = changes(before, after)
    old_revision, new_revision = labels.get(REVISION, ""), metadata["REVISION"]
    if old_revision != new_revision:
        if re.fullmatch(r"[0-9a-f]{40}", old_revision):
            inputs.append(f"- [Build repository changes]({repository}/compare/{old_revision}...{new_revision})")
        else:
            inputs.append(f"- [Build repository revision]({repository}/commit/{new_revision})")
    if legal_material(old) != legal_material(current):
        inputs.append("- Bundled license and notice files changed. See the source and notices reference above.")
    plugins = changes(pins(old), pins(current))
    modules = changes(dependencies(old), dependencies(current))
    if not modules and (old / "go-graph.txt").read_bytes() != (current / "go-graph.txt").read_bytes():
        inputs.append("- The resolved Go dependency graph changed with the same selected module versions.")
    for title, entries in (("Build inputs", inputs), ("Caddy plugins", plugins), ("Go module versions", modules)):
        if entries:
            lines += [f"### {title}", "", *entries, ""]
    if not (inputs or plugins or modules):
        lines += ["No changes to the compared build inputs. This is a rebuild."]
    return "\n".join(lines).rstrip() + "\n"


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
