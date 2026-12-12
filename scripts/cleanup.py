import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from config import config
from registry import IMAGE_TYPES, INDEX_TYPES, Registry

BUILD = re.compile(r"([0-9]+)\.[0-9]+\.[0-9]+-build\.[0-9]+\.[0-9]+")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")


def api(*args):
    return subprocess.run(["gh", "api", *args], text=True, check=True, capture_output=True).stdout


def inventory(endpoint, registry):
    pages = json.loads(api("--paginate", "--slurp", f"{endpoint}?per_page=100"))
    versions = {}
    by_tag = {}
    for entry in (version for page in pages for version in page):
        name = entry["name"]
        tags = set(entry["metadata"]["container"]["tags"])
        if not DIGEST.fullmatch(name) or name in versions or tags & by_tag.keys():
            raise ValueError("Unrecognized or duplicate GHCR package metadata")
        versions[name] = {"id": entry["id"], "created": datetime.fromisoformat(entry["created_at"]), "tags": tags}
        by_tag.update(dict.fromkeys(tags, name))
    if set(registry.tags()) != by_tag.keys():
        raise ValueError("Registry and Packages API disagree on tags; wait for GHCR to synchronize")
    for tag, expected in by_tag.items():
        if registry.manifest(tag)[0] != expected:
            raise ValueError(f"Registry and Packages API disagree on {tag}")
    return versions


def graph(registry, versions):
    children = {}
    attachments = defaultdict(set)
    subjects = defaultdict(set)
    todo = list(versions)
    while todo:
        name = todo.pop()
        if name in children:
            continue
        _, manifest = registry.manifest(name)
        media_type = manifest.get("mediaType")
        if media_type in INDEX_TYPES:
            dependencies = {item["digest"] for item in manifest["manifests"]}
            for descriptor in manifest["manifests"]:
                attachment = descriptor.get("annotations", {}).get("vnd.docker.reference.digest")
                if attachment:
                    if attachment not in dependencies:
                        raise ValueError(f"Attestation subject is missing from index {name}")
                    subjects[descriptor["digest"]].add(attachment)
                    attachments[attachment].add(descriptor["digest"])
        elif media_type in IMAGE_TYPES:
            dependencies = set()  # Configs and layers are blobs, not package versions.
        else:
            raise ValueError(f"Unsupported registry manifest type at {name}: {media_type}")
        if manifest.get("subject"):
            subject = manifest["subject"]["digest"]
            dependencies.add(subject)
            attachments[subject].add(name)
        if any(not DIGEST.fullmatch(item) for item in dependencies):
            raise ValueError(f"Unknown manifest descriptor in {name}")
        children[name] = dependencies
        todo.extend(dependencies - children.keys())
    for name, references in subjects.items():
        children[name].update(references)
    return children, attachments


def plan(versions, manifests, attachments, settings, now):
    cutoff = now - timedelta(days=settings["retention_days"])
    untagged_cutoff = now - timedelta(days=settings["retention_untagged_days"])
    roots = set()
    builds = Counter()
    ordered = sorted(versions, key=lambda key: (versions[key]["created"], versions[key]["id"]), reverse=True)
    for name in ordered:
        version = versions[name]
        tags = version["tags"]
        ids = [tag for tag in sorted(tags) if BUILD.fullmatch(tag)]
        if len(ids) == 1:
            major = BUILD.fullmatch(ids[0])[1]
            builds[major] += 1
            if builds[major] <= settings["retention_min_builds"] or version["created"] >= cutoff:
                roots.add(name)
            historical = {ids[0].split("-build.")[0], ids[0].split("-build.")[0].rsplit(".", 1)[0]}
            if tags - historical - {ids[0]}:
                roots.add(name)
        elif tags or version["created"] >= untagged_cutoff:
            roots.add(name)

    keep = set()
    while roots:
        name = roots.pop()
        if name not in keep:
            keep.add(name)
            roots.update(manifests[name] | attachments.get(name, set()))

    # If a retained OCI object names a child, the child is retained. Delete the
    # remaining parents before children so an interrupted cleanup leaves valid indexes.
    remaining = set(versions) - keep
    incoming = Counter(child for parent in remaining for child in manifests[parent] & remaining)
    candidates = []
    while remaining:
        ready = sorted(name for name in remaining if not incoming[name])
        if not ready:
            raise ValueError("Cycle in OCI graph; refusing deletion")
        candidates.extend(ready)
        remaining.difference_update(ready)
        for parent in ready:
            for child in manifests[parent]:
                incoming[child] -= 1
    return candidates


def main():
    settings = config()
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
        if settings["license_mode"] == "report":
            print("GHCR cleanup is disabled in report mode.", file=summary)
            return
        if not settings["cleanup_enabled"]:
            print("Cleanup is disabled in build.toml.", file=summary)
            return
        registry = Registry()
        owner_type = api(f"/repos/{os.environ['GITHUB_REPOSITORY']}", "--jq", ".owner.type").strip()
        if owner_type not in {"User", "Organization"}:
            raise ValueError(f"Unknown repository owner type: {owner_type}")
        org = owner_type == "Organization"
        owner = f"orgs/{registry.owner}" if org else f"users/{registry.owner}"
        endpoint = f"/{owner}/packages/container/caddy-custom/versions"
        delete_endpoint = endpoint if org else "/user/packages/container/caddy-custom/versions"
        versions = inventory(endpoint, registry)
        manifests, attachments = graph(registry, versions)
        candidates = plan(versions, manifests, attachments, settings, datetime.now(timezone.utc))
        plan_bytes = json.dumps([
            (versions[name]["id"], name, sorted(versions[name]["tags"])) for name in candidates
        ], separators=(",", ":")).encode()
        review = hashlib.sha256(plan_bytes).hexdigest()
        print("### GHCR retention", file=summary)
        print(f"\n{len(versions)} versions. {len(candidates)} eligible for deletion.\n", file=summary)
        for name in candidates:
            detail = ", ".join(sorted(versions[name]["tags"])) or "untagged"
            print(f"- `{name}` — {detail}", file=summary)
        print(f"\nPlan SHA-256: `{review}`", file=summary, flush=True)

        if os.environ["APPLY"] != "true":
            print("\nDry-run. No versions were deleted.", file=summary)
            return
        if os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch" and os.environ["PLAN_SHA256"] != review:
            raise ValueError("Supply the exact SHA-256 from a reviewed dry-run. The candidate list may have changed.")
        if not candidates:
            return
        if inventory(endpoint, registry) != versions:
            raise ValueError("The package changed while preparing cleanup")
        for name in candidates:
            identifier = versions[name]["id"]
            # Refuse a concurrent tag changes before each DELETE. The workflows
            # also share a concurrency group. External registry writers must be paused.
            target = json.loads(api(f"{endpoint}/{identifier}"))
            if target["name"] != name or set(target["metadata"]["container"]["tags"]) != versions[name]["tags"]:
                raise ValueError(f"The package version changed before deletion: {name}")
            api("--method", "DELETE", f"{delete_endpoint}/{identifier}")
            print(f"- Deleted `{name}`", file=summary, flush=True)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.exit(error.stderr or str(error))
