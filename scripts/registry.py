import base64
import hashlib
import json
import os
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

FINGERPRINT = "io.github.caddy-custom.fingerprint"
INDEX_TYPES = {"application/vnd.oci.image.index.v1+json",
               "application/vnd.docker.distribution.manifest.list.v2+json"}
IMAGE_TYPES = {"application/vnd.oci.image.manifest.v1+json",
               "application/vnd.docker.distribution.manifest.v2+json",
               "application/vnd.oci.artifact.manifest.v1+json"}
ACCEPT = ", ".join(sorted(INDEX_TYPES | IMAGE_TYPES))


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class Registry:
    def __init__(self, write=False):
        self.owner = os.environ["GITHUB_REPOSITORY_OWNER"].lower()
        self.image = f"ghcr.io/{self.owner}/caddy-custom"
        self.api = f"https://ghcr.io/v2/{self.owner}/caddy-custom"
        self.actor = os.environ["GITHUB_ACTOR"]
        self.password = os.environ["GH_TOKEN"]
        scope = f"repository:{self.owner}/caddy-custom:pull" + (",push" if write else "")
        query = urlencode({"service": "ghcr.io", "scope": scope})
        credentials = base64.b64encode(f"{self.actor}:{self.password}".encode()).decode()
        with urlopen(Request(f"https://ghcr.io/token?{query}", headers={
            "Authorization": f"Basic {credentials}",
        }), timeout=30) as response:
            self.token = json.load(response)["token"]

    def manifest(self, reference, missing_ok=False):
        url = f"{self.api}/manifests/{quote(reference, safe=':')}"
        headers = {"Authorization": f"Bearer {self.token}", "Accept": ACCEPT}
        try:
            with urlopen(Request(url, headers=headers), timeout=60) as response:
                raw = response.read()
                current = digest(raw)
                reported = response.headers.get("Docker-Content-Digest")
                if reported and current != reported:
                    raise ValueError(f"Registry digest mismatch: {reference}, {current}, {reported}")
        except HTTPError as error:
            if error.code == 404 and missing_ok:
                errors = json.load(error).get("errors", [])
                if errors and all(e["code"] in {"NAME_UNKNOWN", "MANIFEST_UNKNOWN"} for e in errors):
                    return None
            raise
        if reference.startswith("sha256:") and reference != current:
            raise ValueError(f"Requested {reference}, registry returned {current}")
        return current, json.loads(raw)

    def tags(self):
        url = f"{self.api}/tags/list?n=100"
        expected = f"{self.api}/tags/list?"
        while url:
            if not url.startswith(expected):
                raise ValueError(f"Unexpected registry pagination URL: {url}")
            with urlopen(Request(url, headers={"Authorization": f"Bearer {self.token}"}),
                         timeout=60) as response:
                yield from json.load(response).get("tags") or []
                link = response.headers.get("Link")
            if link:
                from urllib.parse import urljoin
                url = urljoin(url, link.split(";", 1)[0].strip("<> "))
            else:
                url = None
