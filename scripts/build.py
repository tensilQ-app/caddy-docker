import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
from datetime import datetime, timezone
from pathlib import Path

from config import config, override, platforms, plugins
from license_bundle import CORE_JSON_NOTICE, SOURCE_ARTIFACT, create_bundle, file_hash, publish_bundle, read_apks
from registry import FINGERPRINT, INDEX_TYPES, Registry, digest
from release_notes import IMAGE_VERSION, prune_releases, public_platforms, publish_release, read_previous, release_body, vulnerability_notes


from retry_release import ALPINE_PENDING
from security import download_database, enforce_security, pull_platforms, scan_platforms


WORK = Path(".build")


def command(*args, capture=False, **kwargs):
    print("+", *args, flush=True)
    try:
        return subprocess.run(args, check=True, text=True, capture_output=capture, **kwargs).stdout
    except subprocess.CalledProcessError as error:
        if capture:
            print(error.stdout or "", end="", file=sys.stderr)
            print(error.stderr or "", end="", file=sys.stderr)
        raise


def summary(message):
    print(message, flush=True)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as output:
        print(message, file=output)


def pinned(repository, tag):
    result = command("docker", "buildx", "imagetools", "inspect", f"{repository}:{tag}", capture=True)
    match = re.search(r"^Digest:\s*(sha256:[a-f0-9]{64})\s*$", result, re.MULTILINE)
    if not match:
        raise ValueError(f"No manifest digest for {repository}:{tag}: {result}")
    return f"{repository}@{match[1]}"


def fingerprint_state(builder, runtime, major, platforms, dependency_update, license_mode, caddyfile, packages):
    parameters = {"builder": builder, "runtime": runtime, "major": major,
                  "platforms": platforms, "dependency_update": dependency_update, "license_mode": license_mode,
                  "runtime_packages": packages}
    files = [Path("Dockerfile"), Path(".dockerignore"), Path(".github/workflows/build.yml"), Path("LICENSE"), Path("license-policy.json"), CORE_JSON_NOTICE, caddyfile]
    files += [Path(f"scripts/{name}") for name in ("build.py", "config.py", "resolve.sh", "registry.py", "license_bundle.py", "security.py", "retry_release.py")]
    files += sorted(path for path in (WORK / "info").iterdir() if path.name != "go.sum")
    files += sorted((WORK / "source").glob("*.go"))
    state = {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in files}
    state["parameters"] = parameters
    return state


def fingerprint(state):
    return hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()


def legacy_fingerprint(state, compatibility=Path("scripts/fingerprint_compat.json")):
    """Compare an old image without rebuilding solely to migrate its fingerprint.

    Only the exact maintenance edits recorded in the compatibility file may
    be replaced. A later change to any actual build file is never masked.
    All current resolved inputs, APK inventory and other file hashes remain
    part of the old-format comparison.
    """
    migration = json.loads(compatibility.read_text())
    legacy = dict(state)
    for name, hashes in migration["replaced"].items():
        if state.get(name) != hashes["after"]:
            return None
        legacy[name] = hashes["before"]
    for name, old_hash in migration["removed"].items():
        if name in state:
            return None
        legacy[name] = old_hash
    return fingerprint(legacy)


def published_unchanged(registry, annotations, signature, legacy_signature=None):
    source = annotations.get(SOURCE_ARTIFACT, "").removeprefix(f"{registry.image}:")
    previous = annotations.get(FINGERPRINT)
    return (bool(previous) and previous in (signature, legacy_signature)
            and source.startswith("source-") and registry.manifest(source, missing_ok=True) is not None)


def platform_inventory(directory, platform, count):
    return directory / platform.replace("/", "_") if count > 1 else directory


def installed_packages(path):
    return sorted(read_apks(path), key=lambda package: package["name"])


def resolve_runtime_packages(runtime, platforms):
    directory = WORK / "package-inventory"
    command("docker", "buildx", "build", "--platform", ",".join(platforms),
            "--target", "package-inventory", "--no-cache-filter", "package-probe",
            "--build-arg", f"RUNTIME_IMAGE={runtime}", "--build-arg", f"BUILDER_IMAGE={runtime}",
            "--output", f"type=local,dest={directory}", "--provenance=false", ".")
    upgrades, packages = [], {}
    for platform in platforms:
        inventory = platform_inventory(directory, platform, len(platforms))
        before = installed_packages(inventory / "stock-apk-installed")
        after = installed_packages(inventory / "apk-installed")
        packages[platform] = after
        if before != after:
            upgrades.append(platform)
        previous = {pkg["name"]: pkg["version"] for pkg in before}
        updated = [f"{pkg['name']} {pkg['version']}" for pkg in after
                   if previous.get(pkg["name"]) != pkg["version"]]
        description = ", ".join(updated) or "all installed Alpine packages are current"
        summary(f"- `{platform}` runtime packages: {description}.")
    return upgrades, packages


def load_layout(archive):
    layout = WORK / "oci"
    with tarfile.open(archive) as source:
        source.extractall(layout, filter="data")
    root, = json.loads((layout / "index.json").read_text())["manifests"]
    root_path = layout / "blobs" / root["digest"].replace(":", "/")
    data = root_path.read_bytes()
    if digest(data) != root["digest"]:
        raise ValueError("Invalid manifest digest in exported OCI index")
    index = json.loads(data)
    if index.get("mediaType") not in INDEX_TYPES:
        raise ValueError("Buildx did not export a multi-platform index")
    return layout, root["digest"], index


def platform_name(fields):
    system, arch = fields.get("os", "unknown"), fields.get("architecture", "unknown")
    variant = fields.get("variant", "")
    if arch == "arm":
        variant = variant or "v7"
    elif (arch, variant) in {("arm64", "v8"), ("arm64", "v8.0"), ("amd64", "v1")}:
        variant = ""
    return f"{system}/{arch}" + (f"/{variant}" if variant else "")


def platform_descriptor(index, platform, reference):
    matches = [item for item in index.get("manifests", [])
               if platform_name(item.get("platform") or {}) == platform]
    if len(matches) != 1:
        raise ValueError(f"{reference}: expected one manifest for {platform}, found {len(matches)}")
    return matches[0]


def smoke(layout, index, platform, version, image_version, caddyfile, notices_digest, apk_digest):
    system, arch, *variant = platform.split("/")
    tag = platform.removeprefix("linux/").replace("/", "-")
    image = f"caddy-smoke:{tag}"
    descriptor = platform_descriptor(index, platform, "built OCI index")
    single = WORK / f"oci-{tag}"
    single.mkdir()
    (single / "blobs").symlink_to((layout / "blobs").resolve(), target_is_directory=True)
    shutil.copyfile(layout / "oci-layout", single / "oci-layout")
    (single / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [descriptor]}))
    override_variant = ["--override-variant", variant[0]] if variant else []
    command("skopeo", "--override-os", system, "--override-arch", arch, *override_variant, "copy",
            f"oci:{single.resolve()}", f"docker-daemon:{image}")
    labels = json.loads(command("docker", "image", "inspect", "--format", "{{json .Config.Labels}}",
                                image, capture=True))
    if labels.get(IMAGE_VERSION) != image_version:
        raise ValueError(f"{platform}: image version label does not match the release tag")
    run = ("docker", "run", "--rm", "--platform", platform)
    installed = command(*run, "--entrypoint", "sh", image, "-ec",
                        'printf "%s\\n" "$CADDY_VERSION"; caddy version', capture=True).splitlines()
    if installed[0] != version or installed[1].split()[0] != version:
        raise ValueError(f"{platform}: unexpected Caddy version: {installed}")
    capability = command(*run, image, "getcap", "/usr/bin/caddy", capture=True).strip()
    if capability != "/usr/bin/caddy cap_net_bind_service=p":
        raise ValueError(f"{platform}: unexpected Caddy file capability: {capability}")
    notices = command(*run, image, "sha256sum", "/usr/share/caddy-custom/notices.tar.gz", capture=True)
    if notices.split()[0] != notices_digest:
        raise ValueError(f"{platform}: source and license notices differ from the published bundle")
    installed_apks = command(*run, image, "sha256sum", "/lib/apk/db/installed", capture=True)
    if installed_apks.split()[0] != apk_digest:
        raise ValueError(f"{platform}: runtime packages differ from the audited inventory")
    actual = json.loads(command(*run, image, "caddy", "list-modules", "--json", "--skip-standard",
                                capture=True))
    recognized = {(item.get("package_url"), item.get("version")) for item in actual}
    for line in (WORK / "info/pins.tsv").read_text().splitlines():
        package, module, required = line.split("\t")
        if package != "-" and (module, required) not in recognized:
            raise ValueError(f"{platform}: Caddy did not register a module from {package} ({module}@{required})")
    config_mount = ("-v", f"{caddyfile.resolve()}:/etc/caddy/Caddyfile:ro")
    command(*run, *config_mount, image, "caddy", "validate", "--config", "/etc/caddy/Caddyfile",
            "--adapter", "caddyfile")
    container = command(*run, "-d", "-p", "127.0.0.1::8080", *config_mount, image, capture=True).strip()
    try:
        address = command("docker", "port", container, "8080/tcp", capture=True).strip()
        for _ in range(20):
            response = subprocess.run(["curl", "-fsS", "--max-time", "2", f"http://{address}/healthz"],
                                      capture_output=True, text=True)
            if response.returncode == 0 and response.stdout == "caddy-custom-ok":
                return image
            time.sleep(1)
        command("docker", "logs", container)
        raise ValueError(f"{platform}: smoke endpoint did not return caddy-custom-ok")
    finally:
        subprocess.run(["docker", "rm", "-f", container], check=False)


def verify_branch():
    remote = command("git", "ls-remote", "origin", os.environ["DEFAULT_REF"], capture=True)
    if not remote or remote.split()[0] != os.environ["REVISION"]:
        raise ValueError("The default branch advanced during this run. Run the current revision.")


def promote(registry, reference, release_digest, tags):
    pending = []
    for tag in tags:
        current = registry.manifest(tag, missing_ok=True)
        if not current or current[0] != release_digest:
            pending += ["-t", f"{registry.image}:{tag}"]
    if pending:
        verify_branch()
        command("docker", "buildx", "imagetools", "create", *pending,
                f"{registry.image}@{release_digest}")
        for tag in tags:
            if registry.manifest(tag)[0] != release_digest:
                raise ValueError(f"Promotion of {tag} did not preserve the image digest: {reference}")
    return bool(pending)


def release_tags(version, major, default):
    exact = version.removeprefix("v")
    tags = [exact, exact.rsplit(".", 1)[0], str(major)]
    if major == default:
        tags.append("latest")
    return tags


def main(mode, major):
    settings = config()
    license_mode = settings["license_mode"]
    selected_platforms = platforms()
    if major not in settings["caddy_major_versions"]:
        raise ValueError(f"Major {major} is not enabled")
    if mode in {"prepare", "probe"}:
        WORK.mkdir()
        base = settings["caddy_image"]
        builder = pinned(base, f"{major}-builder-alpine")
        runtime = pinned(base, f"{major}-alpine")
        runtime_index = json.loads(command("docker", "buildx", "imagetools", "inspect", "--raw",
                                           runtime, capture=True))
        for platform in sorted(set(selected_platforms) | {"linux/amd64"}):
            platform_descriptor(runtime_index, platform, runtime)
        version = command("docker", "run", "--rm", "--platform", "linux/amd64", "--entrypoint",
                          "caddy", runtime, "version", capture=True).split()[0]
        if not re.fullmatch(rf"v{major}\.\d+\.\d+", version):
            raise ValueError(f"Unexpected official stable Caddy version: {version}")
        if major != 2:
            raise ValueError(f"Caddy {major}: verify its official recipe and adapt scripts/resolve.sh and the smoke interface")
        (WORK / "plugins.txt").write_text("".join(f"{spec}\n" for spec in plugins(major)))
        command("docker", "run", "--rm", "--platform", "linux/amd64",
                "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
                "-v", f"{WORK.resolve()}:/work", "-v", f"{Path('scripts/resolve.sh').resolve()}:/resolve.sh:ro",
                "--entrypoint", "sh", builder, "/resolve.sh", version, settings["dependency_update"],
                ",".join(selected_platforms))
        caddyfile = override("tests/Caddyfile", major, "")
        upgrades, packages = resolve_runtime_packages(runtime, selected_platforms)
        inputs = fingerprint_state(builder, runtime, major, selected_platforms,
                                   settings["dependency_update"], license_mode, caddyfile, packages)
        signature = fingerprint(inputs)
        state = {"builder": builder, "runtime": runtime, "version": version, "fingerprint": signature,
                 "apk_upgrade_platforms": upgrades, "runtime_packages": packages}
        (WORK / "state.json").write_text(json.dumps(state))
        registry = Registry(write=mode == "prepare")
        previous = registry.manifest(str(major), missing_ok=True)
        annotations = previous[1].get("annotations", {}) if previous else {}
        legacy = legacy_fingerprint(inputs) if annotations.get(FINGERPRINT) != signature else None
        unchanged = published_unchanged(registry, annotations, signature, legacy)
        if mode == "probe":
            summary(f"Published fingerprint: {annotations.get(FINGERPRINT, 'missing')}. "
                    f"Compatible legacy fingerprint: {legacy or 'not applicable'}.")
        build = not unchanged or os.environ.get("FORCE") == "true"
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            print(f"build={str(build).lower()}", file=out)
        action = "Would build and test" if mode == "probe" else "Building and testing"
        summary(f"### Caddy {version}\n\nLicense mode: `{license_mode}`. Fingerprint `{signature}`. "
                + (f"{action} {', '.join(selected_platforms)}." if build
                   else "Matches the published build."))
        if mode == "prepare" and not build:
            tags = release_tags(version, major, settings["caddy_default_major"])
            if promote(registry, version, previous[0], tags):
                summary(f"Reconciled release aliases for {version}.")
            prune_releases(command, major, annotations.get(IMAGE_VERSION))
        return

    if mode != "publish":
        raise ValueError(f"Unknown build mode: {mode}")
    state = json.loads((WORK / "state.json").read_text())
    version = state["version"]
    semver = version.removeprefix("v")
    build_id = f"{os.environ['GITHUB_RUN_ID']}.{os.environ['GITHUB_RUN_ATTEMPT']}"
    immutable = f"{semver}-build.{build_id}"
    registry = Registry(write=True)
    source_tag = f"source-{immutable}"
    source_reference = f"{registry.image}:{source_tag}"
    archive = WORK / "image.tar"
    metadata = {
        "BUILDER_IMAGE": state["builder"], "RUNTIME_IMAGE": state["runtime"],
        "APK_UPGRADE_PLATFORMS": ",".join(state["apk_upgrade_platforms"]),
        "VERSION": version, "IMAGE_VERSION": immutable, "FINGERPRINT": state["fingerprint"], "BUILD_ID": build_id,
        "SOURCE_URL": f"{os.environ['GITHUB_SERVER_URL']}/{os.environ['GITHUB_REPOSITORY']}",
        "REVISION": os.environ["REVISION"], "SOURCE_ARTIFACT": source_reference,
        "CREATED": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    build_args = [arg for name, value in metadata.items() for arg in ("--build-arg", f"{name}={value}")]
    platform_list = ",".join(selected_platforms)
    command("docker", "buildx", "build", "--platform", platform_list, "--target", "binary-inventory",
            "--output", f"type=local,dest={WORK / 'binary-inventory'}",
            "--provenance=false", *build_args, ".")
    for platform in selected_platforms:
        inventory = platform_inventory(WORK / "binary-inventory", platform, len(selected_platforms))
        if installed_packages(inventory / "apk-installed") != state["runtime_packages"][platform]:
            print(ALPINE_PENDING, flush=True)
            raise ValueError(f"{platform}: Alpine packages changed between resolution and build")

    summary("Collecting exact sources and upstream notices.")
    if license_mode == "report":
        summary("Report mode: redistribution review is disabled. The package owner is responsible "
                "for verifying permission to distribute this image and its source bundle.")
    bundle = create_bundle(WORK, state["builder"], state["runtime"], selected_platforms,
                           strict=license_mode == "strict")
    notices = bundle / "notices.tar.gz"
    notices_digest = file_hash(notices)
    shutil.copyfile(notices, WORK / "info/notices.tar.gz")
    command("docker", "buildx", "build", "--platform", platform_list,
            "--output", f"type=oci,dest={archive}", "--provenance=mode=min",
            "--annotation", f"index:{IMAGE_VERSION}={immutable}",
            "--annotation", f"index:{FINGERPRINT}={state['fingerprint']}",
            "--annotation", f"index:org.opencontainers.image.source={metadata['SOURCE_URL']}",
            "--annotation", f"index:{SOURCE_ARTIFACT}={source_reference}",
            *build_args, ".")
    layout, release_digest, index = load_layout(archive)
    if index.get("annotations", {}).get(FINGERPRINT) != state["fingerprint"]:
        raise ValueError("Exported OCI index is missing its fingerprint")
    if index.get("annotations", {}).get(SOURCE_ARTIFACT) != source_reference:
        raise ValueError("Exported OCI index is missing its source bundle reference")
    candidate_images = {}
    for platform in selected_platforms:
        audited_apks = bundle / "notices" / "inventory" / platform.removeprefix("linux/").replace("/", "-") / "apk-installed"
        candidate_images[platform] = smoke(layout, index, platform, version, immutable,
                                           override("tests/Caddyfile", major, ""), notices_digest,
                                           file_hash(audited_apks))
        summary(f"- `{platform}` passed Caddy version, module, configuration and HTTP checks.")
    download_database(command)
    candidate_findings = scan_platforms(command, candidate_images, "candidate")

    previous_manifest = registry.manifest(str(major), missing_ok=True)
    previous_findings = {}
    if previous_manifest:
        comparable = {platform: digest for platform, digest in public_platforms(previous_manifest[1], platform_name).items()
                      if platform in candidate_images}
        previous_images = pull_platforms(command, registry.image, comparable)
        previous_findings = scan_platforms(command, previous_images, "previous")
    enforce_security(previous_findings, candidate_findings, release=True)
    summary("Trivy found no new or worsened fixable HIGH/CRITICAL vulnerabilities.")

    verify_branch()
    if registry.manifest(immutable, missing_ok=True):
        raise ValueError(f"Immutable tag already exists: {immutable}")
    previous = read_previous(command, registry, previous_manifest, platform_name, WORK / "previous")
    notes = WORK / "release-notes.md"
    previous_cves = {platform: scan.findings for platform, scan in previous_findings.items()}
    candidate_cves = {platform: scan.findings for platform, scan in candidate_findings.items()}
    notes.write_text(release_body(metadata["SOURCE_URL"], f"{registry.image}:{immutable}", WORK / "info",
                                  metadata, selected_platforms, previous)
                     + "\n".join(vulnerability_notes(previous_cves, candidate_cves)) + "\n")
    source_digest = publish_bundle(registry, source_tag, bundle)
    summary(f"- Source and notices: `{source_reference}` (`{source_digest}`).")
    verify_branch()
    command("skopeo", "copy", "--all", "--preserve-digests", f"oci:{layout.resolve()}",
            f"docker://{registry.image}:{immutable}")
    if registry.manifest(immutable)[0] != release_digest:
        raise ValueError(f"Published digest does not match the tested OCI archive: {immutable}")
    tags = release_tags(version, major, settings["caddy_default_major"])
    verify_branch()
    publish_release(command, immutable, notes, major == settings["caddy_default_major"])
    promote(registry, immutable, release_digest, tags)
    prune_releases(command, major, immutable)
    summary(f"\nPublished `{registry.image}:{immutable}` at `{release_digest}`. "
            f"Release tags: {', '.join(tags)}.")


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]))
