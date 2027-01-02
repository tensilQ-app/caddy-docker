"""Collect release notices and corresponding source without adding sources to runtime layers."""

import concurrent.futures
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import zipfile
from pathlib import Path, PurePosixPath
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

APORTS = "https://gitlab.alpinelinux.org/api/v4/projects/alpine%2Faports/repository/archive.tar.gz"
SPDX_VERSION = "v3.26.0"
SOURCE_ARTIFACT = "io.github.caddy-custom.source-artifact"
SOURCE_TYPE = "application/vnd.caddy-custom.sources.v1"
SOURCE_FILES = ("notices.tar.gz", "sources.tar")
IPSTORE = "github.com/hslatman/ipstore@v0.5.0"
CORE_JSON_MODULE = "github.com/go-openapi/core/json"
CORE_JSON_NOTICE = Path("upstream-notices/go-openapi-core-json-v0.0.5-NOTICE")
NOTICE = re.compile(r"^(?:licen[sc]e|copying|copyright|notice|patents|unlicense|eula|terms|redistribution)(?:[._-].*)?$", re.I)
SHA512 = re.compile(r"([0-9a-f]{128})\s+(\S+)")
APORT = re.compile(r"[a-zA-Z0-9_.+-]+")
VERSION = re.compile(r"[a-zA-Z0-9_.+-]+")
GO_VERSION = re.compile(r"go\d+\.\d+\.\d+")
GO_MODULE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._~+!/-]*")


def run(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


def request(url):
    headers = {"User-Agent": "caddy-custom-source-bundle"}
    for attempt in range(3):
        try:
            return urlopen(Request(url, headers=headers), timeout=90)
        except HTTPError as error:
            if attempt == 2 or error.code not in {429, 500, 502, 503, 504}:
                raise
        except (TimeoutError, OSError):
            if attempt == 2:
                raise


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def file_hash(path, algorithm="sha256"):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, algorithm).hexdigest()


def fetch(path, url, algorithm, expected):
    path.parent.mkdir(parents=True, exist_ok=True)
    with request(url) as response, path.open("wb") as output:
        shutil.copyfileobj(response, output)
    if file_hash(path, algorithm) != expected:
        path.unlink()
        raise ValueError(f"Source checksum mismatch: {url}")


def source_name(name):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise ValueError(f"Unsafe archive path: {name}")
    return path


def is_notice(name):
    return bool(NOTICE.fullmatch(name)) and not name.endswith((".go", ".c", ".h", ".rs", ".py", ".js"))


def get_notices(archive, destination):
    """Copy exact license and notice files, retaining paths and copyright text."""
    count = 0
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as source:
            for member in source.infolist():
                if not member.is_dir() and is_notice(PurePosixPath(member.filename).name):
                    write(destination / source_name(member.filename), source.read(member))
                    count += 1
    elif archive.name.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")):
        with tarfile.open(archive) as source:
            for member in source:
                if member.isfile() and is_notice(PurePosixPath(member.name).name):
                    write(destination / source_name(member.name), source.extractfile(member).read())
                    count += 1
    return count


def read_apks(path):
    packages = []
    for record in path.read_text().strip().split("\n\n"):
        fields = {line[0]: line[2:] for line in record.splitlines() if len(line) > 1 and line[1] == ":"}
        if not {"P", "V", "L", "o", "c"} <= fields.keys():
            raise ValueError(f"Missing package identity or licensing metadata in {path}")
        if not APORT.fullmatch(fields["o"]) or not re.fullmatch("[0-9a-f]{40}", fields["c"]):
            raise ValueError(f"Invalid Alpine source identity for {fields['P']}")
        packages.append(dict(zip(("name", "version", "license", "origin", "commit"),
                                 (fields[key] for key in "PVLoc"))))
    return packages


def alpine_checksums(recipe):
    match = re.search(r'^sha512sums\s*=\s*"([^"]*)"', recipe, re.MULTILINE)
    if not match:
        if re.search(r"^source\s*=", recipe, re.MULTILINE):
            raise ValueError("APKBUILD declares sources without literal SHA-512 checksums")
        return {}
    checksums = {}
    for line in match[1].strip().splitlines():
        key = SHA512.fullmatch(line.strip())
        if not key or key[2] in checksums:
            raise ValueError(f"Invalid or duplicate Alpine source checksum line: {line}")
        source_name(key[2])
        checksums[key[2]] = key[1]
    return checksums


def aports_directory(path, commit, destination):
    query = urlencode({"sha": commit, "path": path})
    with request(f"{APORTS}?{query}") as response:
        compressed = response.read()
    links = []
    with tarfile.open(fileobj=io.BytesIO(compressed)) as archive:
        for member in archive:
            full = source_name(member.name)
            if not full.parts[0].startswith(f"aports-{commit}-"):
                raise ValueError(f"Unexpected Alpine recipe revision for {path}")
            relative = PurePosixPath(*full.parts[1:])
            if not relative.is_relative_to(path):
                continue
            output = destination / relative.relative_to(path)
            if member.isfile():
                write(output, archive.extractfile(member).read())
                output.chmod(member.mode & 0o777)
            elif member.issym():
                links.append((output, member.linkname))
            elif not member.isdir():
                raise ValueError(f"Unsupported Alpine recipe archive entry: {member.name}")
    for output, link in links:
        resolved = (output.parent / link).resolve()
        if PurePosixPath(link).is_absolute() or not resolved.is_relative_to(destination.resolve()):
            raise ValueError(f"Alpine recipe symlink leaves the package: {output}")
        if not resolved.is_file():
            raise ValueError(f"Missing Alpine recipe symlink target: {output}")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.symlink_to(link)
    if not (destination / "APKBUILD").is_file():
        raise ValueError(f"Alpine recipe archive has no APKBUILD: {path}@{commit}")


def alpine_sources(origin, commit, branches, sources, notices):
    dest = sources / origin / commit
    recipe = dest / "aports"
    for repo in ("main", "community", "testing"):
        try:
            aports_directory(f"{repo}/{origin}", commit, recipe)
            break
        except HTTPError as error:
            if error.code != 404 or recipe.exists():
                raise
    else:
        raise ValueError(f"Could not locate Alpine recipe {origin}@{commit}")
    license_dir = notices / origin / commit
    for item in recipe.rglob("*"):
        if item.is_file() and is_notice(item.name):
            write(license_dir / "aports" / item.relative_to(recipe), item.read_bytes())
    apkbuild = recipe / "APKBUILD"
    write(license_dir / "APKBUILD", apkbuild.read_bytes())
    for filename, checksum in alpine_checksums(apkbuild.read_text()).items():
        local = recipe / filename
        if local.is_file():
            if file_hash(local, "sha512") != checksum:
                raise ValueError(f"Alpine local source checksum mismatch: {origin}/{filename}")
            continue
        archive = dest / "distfiles" / filename
        for branch in (*sorted(branches), "edge"):
            try:
                fetch(archive, f"https://distfiles.alpinelinux.org/distfiles/{branch}/{quote(filename)}",
                      "sha512", checksum)
                break
            except HTTPError as error:
                if error.code != 404:
                    raise
        else:
            raise ValueError(f"Alpine distfile missing: {origin}/{filename}")
        if is_notice(archive.name):
            write(license_dir / "distfiles" / filename, archive.read_bytes())
        else:
            get_notices(archive, license_dir / "distfiles" / filename)


def spdx_notices(packages, notices, *, strict=True):
    expressions = {p["license"] for records in packages.values() for p in records}
    identifiers = set()
    for expression in expressions:
        if expression == "Public Domain":
            continue
        identifiers.update(set(re.findall(r"[a-zA-Z0-9.-]+", expression)) - {"AND", "OR", "WITH"})
    for identifier in sorted(identifiers):
        try:
            with request(f"https://raw.githubusercontent.com/spdx/license-list-data/{SPDX_VERSION}/text/{identifier}.txt") as response:
                content = response.read()
        except (URLError, TimeoutError) as error:
            if strict:
                raise
            print(f"::warning::Could not retrieve SPDX text for Alpine license {identifier}: {error}")
            continue
        write(notices / f"{identifier}.txt", content)


def read_build_info(text):
    version = text.splitlines()[0].rsplit(" ", 1)[-1]
    if not GO_VERSION.fullmatch(version):
        raise ValueError(f"Unknown Go toolchain: {version}")
    modules = {}
    for line in text.splitlines()[1:]:
        fields = line.split()
        if not fields:
            continue
        if fields[0] == "=>":
            raise ValueError("Go module replacement requires a source-bundle policy")
        if fields[0] == "dep" or (fields[0] == "mod" and len(fields) > 2 and fields[2] != "(devel)"):
            if (len(fields) != 4 or not GO_MODULE.fullmatch(fields[1])
                    or not VERSION.fullmatch(fields[2]) or not fields[3].startswith("h1:")):
                raise ValueError(f"Build information lacks a Go source checksum: {line}")
            source_name(fields[1])
            modules[f"{fields[1]}@{fields[2]}"] = fields[3]
    return version, modules


def json_stream(raw):
    decoder = json.JSONDecoder()
    index = 0
    while index < len(raw):
        if raw[index].isspace():
            index += 1
            continue
        item, index = decoder.raw_decode(raw, index)
        yield item


def builder_go(builder, work, *args):
    return run("docker", "run", "--rm", "--platform", "linux/amd64",
               "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
               "-e", "GOTOOLCHAIN=local", "-e", "GOWORK=off", "-e", "GO111MODULE=on",
               "-e", "GOPATH=/work/audit/go", "-e", "GOCACHE=/tmp/go-build",
               "-v", f"{work.resolve()}:/work", "--workdir", "/tmp", "--entrypoint", "go",
               builder, *args)


def core_json_notice(version):
    """Go module ZIPs inherit LICENSE, but omit the repository's root NOTICE.

    Fetch the exact version's upstream NOTICE. A missing or changed notice
    must never be silently replaced with a previously approved one. The
    strict license policy checks its bytes together with all ZIP notices.
    """
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?", version):
        raise ValueError(f"Unsupported go-openapi/core/json version: {version}")
    url = f"https://raw.githubusercontent.com/go-openapi/core/refs/tags/json/{version}/NOTICE"
    with request(url) as response:
        content = response.read(1024 * 1024 + 1)
    if not content.strip() or len(content) > 1024 * 1024:
        raise ValueError(f"Missing or oversized upstream NOTICE for {CORE_JSON_MODULE}@{version}")
    return content


def collect_go(downloads, wanted, audit, sources, notices, *, strict=True):
    remaining = dict(wanted)
    for module in downloads:
        key = f"{module['Path']}@{module['Version']}"
        if module["Sum"] != remaining.pop(key):
            raise ValueError(f"Go source checksum mismatch: {key}")
        original = audit.parent / Path(module["Zip"]).relative_to("/work")
        archive = sources / f"{key}.zip"
        archive.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(original, archive)
        destination = notices / key
        with zipfile.ZipFile(archive) as data:
            files = data.namelist()
            root_notice = any(filename.startswith(f"{key}/") and "/" not in filename[len(key) + 1:]
                              and is_notice(PurePosixPath(filename).name)
                              and re.match(r"^(?:licen[sc]e|copying)(?:[._-].*)?$",
                                           PurePosixPath(filename).name, re.I)
                              for filename in files)
            if not root_notice:
                header = b""
                if key == IPSTORE and f"{key}/ipstore.go" in files:
                    header = data.read(f"{key}/ipstore.go").split(b"package ipstore", 1)[0]
                if b"Licensed under the Apache License, Version 2.0" in header:
                    write(destination / "upstream-source-header.txt", header)
                    write(destination / "Apache-2.0.txt", Path("LICENSE").read_bytes())
                elif strict:
                    raise ValueError(f"Go module has no root license; review before publication: {key}")
                else:
                    print(f"::warning::Go module has no root license: {key}")
        get_notices(archive, destination)
        if module["Path"] == CORE_JSON_MODULE:
            write(destination / "NOTICE.upstream", core_json_notice(module["Version"]))
    if remaining:
        raise ValueError(f"Go source downloads incomplete: {', '.join(sorted(remaining))}")


def collect_toolchains(versions, sources, notices):
    with request("https://go.dev/dl/?mode=json&include=all") as response:
        releases = json.load(response)
    checksums = {item["filename"]: item["sha256"] for release in releases
                 for item in release["files"] if item["kind"] == "source"}
    for version in sorted(versions):
        name = f"{version}.src.tar.gz"
        if name not in checksums:
            raise ValueError(f"Go release has no official source checksum: {version}")
        archive = sources / name
        fetch(archive, f"https://dl.google.com/go/{name}", "sha256", checksums[name])
        with tarfile.open(archive) as source:
            for filename in ("LICENSE", "PATENTS"):
                write(notices / version / filename, source.extractfile(f"go/{filename}").read())


def collect_inventory(work, builder, runtime, platforms, audit):
    sources = audit / "sources"
    notices = audit / "notices"
    by_platform, wanted, branches, go_versions = {}, {}, {}, set()
    evidence = notices / "inventory"
    for platform in platforms:
        tag = platform.removeprefix("linux/").replace("/", "-")
        inventory = work / "binary-inventory"
        if len(platforms) > 1 or not (inventory / "binary-modules.txt").is_file():
            inventory /= platform.replace("/", "_")
        release = re.match(r"\d+\.\d+", (inventory / "alpine-release").read_text())
        if not release:
            raise ValueError(f"Unrecognized Alpine release for {platform}")
        records = read_apks(inventory / "apk-installed")
        # Replaced packages remain in the inherited layers of the image.
        stock_records = read_apks(inventory / "stock-apk-installed")
        by_platform[platform] = records + [record for record in stock_records if record not in records]
        write(evidence / tag / "apk-installed", (inventory / "apk-installed").read_bytes())
        write(evidence / tag / "stock-apk-installed", (inventory / "stock-apk-installed").read_bytes())
        for record in by_platform[platform]:
            key = record["origin"], record["commit"]
            branches.setdefault(key, set()).add(f"v{release[0]}")
        stock = builder_go(builder, work, "version", "-m", f"/work/{inventory.relative_to(work)}/stock-caddy")
        custom = (inventory / "binary-modules.txt").read_bytes()
        for name, contents in (("stock-build-info", (stock + "\n").encode()), ("custom-build-info", custom)):
            version, modules = read_build_info(contents.decode())
            go_versions.add(version)
            for module, checksum in modules.items():
                if wanted.setdefault(module, checksum) != checksum:
                    raise ValueError(f"Conflicting binary source checksums for {module}")
            write(evidence / tag / name, contents)
        for name in ("stock-Caddyfile", "stock-index.html"):
            write(sources / "base-runtime" / tag / name, (inventory / name).read_bytes())
    write(evidence / "alpines.json", (json.dumps(by_platform, indent=2) + "\n").encode())
    write(evidence / "build.json", (json.dumps({"builder": builder, "runtime": runtime,
          "platforms": platforms, "revision": run("git", "rev-parse", "HEAD"),
          "go_modules": wanted}, indent=2) + "\n").encode())
    return by_platform, wanted, branches, go_versions


def license_evidence(audit):
    notices = audit / "notices"
    inventory = notices / "inventory"
    rows = []

    def record(component, version, directory, declarations=()):
        files = sorted({file_hash(path) for path in directory.rglob("*")
                        if path.is_file() and path.name != "APKBUILD"})
        material = json.dumps([files, sorted(declarations)], separators=(",", ":")).encode()
        rows.append((component, version, hashlib.sha256(material).hexdigest()))

    for key in sorted(json.loads((inventory / "build.json").read_text())["go_modules"]):
        module, version = key.rsplit("@", 1)
        record(f"go:{module}", version, notices / "go-modules" / key)
    origins = {}
    for packages in json.loads((inventory / "alpines.json").read_text()).values():
        for package in packages:
            origins.setdefault((package["origin"], package["commit"]), set()).add(
                (package["name"], package["license"]))
    for (origin, commit), declarations in sorted(origins.items()):
        record(f"alpine:{origin}", commit, notices / "alpine" / origin / commit, declarations)
    for directory in sorted((notices / "go-toolchains").iterdir()):
        record("go-toolchain", directory.name, directory)
    return rows


def enforce_license_policy(audit, policy=Path("license-policy.json")):
    approved = json.loads(policy.read_text())
    pending = [(component, version, fingerprint) for component, version, fingerprint in license_evidence(audit)
               if fingerprint not in approved.get(component, [])]
    if pending:
        details = "\n".join(f"  {component}@{version}  {fingerprint}"
                            for component, version, fingerprint in pending)
        raise ValueError("Unreviewed license material. Review the exact upstream terms and source "
                         "obligations before updating license-policy.json:\n" + details)


def create_bundle(work, builder, runtime, platforms, *, strict=True):
    audit = work / "audit"
    sources = audit / "sources"
    notices = audit / "notices"
    by_platform, wanted, branches, go_versions = collect_inventory(work, builder, runtime, platforms, audit)
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        alpine = [pool.submit(alpine_sources, origin, commit, branches[key], sources / "alpine",
                              notices / "alpine") for key in sorted(branches) for origin, commit in [key]]
        downloads = json_stream(builder_go(builder, work, "mod", "download", "-json", *sorted(wanted)))
        collect_go(downloads, wanted, audit, sources / "go-modules", notices / "go-modules", strict=strict)
        collect_toolchains(go_versions, sources / "go-toolchains", notices / "go-toolchains")
        for job in alpine:
            job.result()
    if strict:
        enforce_license_policy(audit)
    spdx_notices(by_platform, notices / "alpine-license-texts", strict=strict)
    write(notices / "Caddy-Docker-LICENSE", Path("LICENSE").read_bytes())
    (sources / "caddy-build").mkdir()
    selected = [name for name in run("git", "ls-files").splitlines()
                if name in {CORE_JSON_NOTICE.as_posix(), ".dockerignore", "Dockerfile", "LICENSE", "build.toml", "platforms.txt", "license-policy.json",
                            ".github/workflows/build.yml", "scripts/build.py", "scripts/config.py",
                            "scripts/license_bundle.py", "scripts/release_notes.py", "scripts/security.py", "scripts/retry_release.py", "scripts/registry.py", "scripts/resolve.sh",
                            "scripts/fingerprint_compat.json"}
                or re.fullmatch(r"modules(?:-[0-9]+)?\.txt|tests/Caddyfile(?:-[0-9]+)?", name)]
    subprocess.run(["git", "archive", "--format=tar.gz", "-o",
                    str((sources / "caddy-build" / "repository.tar.gz").resolve()), "HEAD",
                    "--", *selected], check=True)
    for name in ("go.mod", "go.sum", "main.go"):
        write(sources / "caddy-build" / name, (work / "source" / name).read_bytes())
    with tarfile.open(audit / SOURCE_FILES[0], "w:gz") as archive:
        archive.add(notices, arcname="notices")
    with tarfile.open(audit / SOURCE_FILES[1], "w") as archive:
        archive.add(sources, arcname="sources")
    return audit


def publish_bundle(registry, tag, audit):
    ref = f"{registry.image}:{tag}"
    if registry.manifest(tag, missing_ok=True):
        raise ValueError(f"Immutable source tag already exists: {tag}")
    notices, sources = SOURCE_FILES
    run("oras", "push", "--artifact-type", SOURCE_TYPE, ref,
        f"{notices}:application/gzip", f"{sources}:application/x-tar", cwd=audit)
    digest, manifest = registry.manifest(tag)
    uploaded = {layer.get("annotations", {}).get("org.opencontainers.image.title"):
                (layer["digest"], layer["size"]) for layer in manifest["layers"]}
    expected = {name: ("sha256:" + file_hash(audit / name), (audit / name).stat().st_size)
                for name in SOURCE_FILES}
    if uploaded != expected:
        raise ValueError(f"Published source bundle does not match verified local files: {ref}")
    return f"{registry.image}@{digest}"
