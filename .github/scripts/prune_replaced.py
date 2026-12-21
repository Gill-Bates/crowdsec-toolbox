#!/usr/bin/env python3
#
# .github/scripts/prune_replaced.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Delete the Docker Hub objects a release run replaced.

Re-pointing a tag (a rebuilt version, a `-latest` tag, an architecture fragment) leaves the previous
image or index behind as an untagged object. ``snapshot`` records every digest the tags reach before
the run; ``prune`` deletes those that no tag reaches any more. A digest still reachable from any tag
is never deleted. Usage: prune_replaced.py snapshot|prune FILE
(env IMAGE_NAME, DOCKERHUB_USERNAME, DOCKERHUB_TOKEN).
"""

import base64
import http.client
import json
import os
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any

from ci_output import REPO_URL, log, print_header

__author__ = "Gill-Bates"
SCRIPT = Path(__file__).resolve()
HELP_URL = f"{REPO_URL}/blob/main/.github/scripts/{SCRIPT.name}"

DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
ACCEPT = (
    "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, "
    "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
)
HOST = "registry-1.docker.io"
AUTH_HOST = "auth.docker.io"
TIMEOUT_SECONDS = 30


class PruneError(Exception):
    """The registry state could not be read or a replaced object could not be deleted."""


class Registry:
    """The three registry calls the pruning needs; tests replace this class with a fake."""

    def __init__(self, image: str, token: str):
        self.image = image
        self.token = token

    def _request(self, method: str, path: str, headers: dict[str, str] | None = None) -> tuple[int, str, bytes]:
        connection = http.client.HTTPSConnection(HOST, timeout=TIMEOUT_SECONDS)
        try:
            connection.request(
                method,
                f"/v2/{self.image}/{path}",
                headers={"Authorization": f"Bearer {self.token}", **(headers or {})},
            )
            response = connection.getresponse()
            body = response.read()
            return response.status, response.getheader("Docker-Content-Digest", ""), body
        except (OSError, http.client.HTTPException) as exc:
            raise PruneError(f"{method} {path.split('?', 1)[0]} failed ({exc.__class__.__name__})") from exc
        finally:
            connection.close()

    def list_tags(self) -> list[str]:
        tags: list[str] = []
        last = ""
        while True:
            suffix = f"&last={urllib.parse.quote(last)}" if last else ""
            status, _, body = self._request("GET", f"tags/list?n=100{suffix}")
            if status == 404:
                return tags
            if status != 200:
                raise PruneError(f"listing tags failed: HTTP {status}")
            try:
                page = json.loads(body).get("tags") or []
            except (AttributeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise PruneError("listing tags returned invalid JSON") from exc
            if not page:
                return tags
            tags += page
            last = page[-1]

    def manifest(self, reference: str) -> tuple[int, str, dict[str, Any] | None]:
        status, digest, body = self._request("GET", f"manifests/{urllib.parse.quote(reference)}", {"Accept": ACCEPT})
        if status != 200:
            return status, digest, None
        try:
            return status, digest, json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PruneError(f"manifest of {reference} is not JSON") from exc

    def delete(self, digest: str) -> int:
        return self._request("DELETE", f"manifests/{digest}")[0]


def reachable(registry: Registry) -> list[str]:
    """Every digest a tag reaches, parents before their children, without duplicates."""
    found: dict[str, None] = {}
    for tag in registry.list_tags():
        status, digest, body = registry.manifest(tag)
        if status == 404:
            continue
        if status != 200 or not DIGEST_RE.fullmatch(digest):
            raise PruneError(f"cannot read tag {tag}: HTTP {status}")
        found[digest] = None
        for child in (body or {}).get("manifests", []):
            child_digest = child.get("digest") if isinstance(child, dict) else None
            if not isinstance(child_digest, str) or not DIGEST_RE.fullmatch(child_digest):
                raise PruneError(f"tag {tag} lists a malformed child manifest")
            found[child_digest] = None
    return list(found)


def prune(registry: Registry, before: list[str]) -> tuple[list[str], list[str]]:
    """Delete the digests of ``before`` that no tag reaches now; returns (deleted, kept)."""
    if not isinstance(before, list):
        raise PruneError("the snapshot is not a list of digests")
    invalid = [str(digest) for digest in before if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest)]
    if invalid:
        raise PruneError(f"invalid digest(s) in the snapshot: {', '.join(invalid)}")
    current = set(reachable(registry))
    if before and not current:
        # A release run always leaves tags behind, so an empty list means a registry error.
        raise PruneError("no tag is reachable although the snapshot is not empty; nothing was deleted")
    deleted: list[str] = []
    kept: list[str] = []
    for digest in before:
        if digest in current:
            kept.append(digest)
            continue
        status = registry.delete(digest)
        if status not in (202, 404):
            raise PruneError(f"deleting {digest} failed with HTTP {status}; the step is safe to re-run")
        log("info", f"{'Deleted' if status == 202 else 'Already gone:'} {digest}")
        deleted.append(digest)
    return deleted, kept


def login(image: str, *, delete: bool = False) -> Registry:
    username = os.environ.get("DOCKERHUB_USERNAME", "")
    password = os.environ.get("DOCKERHUB_TOKEN", "")
    if not image or not username or not password:
        raise PruneError("IMAGE_NAME, DOCKERHUB_USERNAME and DOCKERHUB_TOKEN are required")
    basic = base64.b64encode(f"{username}:{password}".encode()).decode()
    scope = urllib.parse.quote(f"repository:{image}:{'pull,delete' if delete else 'pull'}")
    connection = http.client.HTTPSConnection(AUTH_HOST, timeout=TIMEOUT_SECONDS)
    try:
        connection.request(
            "GET", f"/token?service=registry.docker.io&scope={scope}", headers={"Authorization": f"Basic {basic}"}
        )
        response = connection.getresponse()
        if response.status != 200:
            raise PruneError(f"registry token request failed: HTTP {response.status}")
        answer = json.loads(response.read())
    except (OSError, http.client.HTTPException, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PruneError(f"registry token request failed ({exc.__class__.__name__})") from exc
    finally:
        connection.close()
    token = answer.get("token") if isinstance(answer, dict) else None
    if not isinstance(token, str) or not token:
        raise PruneError("registry token response holds no token")
    return Registry(image, token)


def main(argv: list[str] | None = None) -> int:
    sys.stdout.reconfigure(line_buffering=True)
    description = (__doc__ or "").strip().splitlines()[0]
    print_header(SCRIPT, description, __author__, HELP_URL)
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2 or args[0] not in {"snapshot", "prune"}:
        log("error", "usage: prune_replaced.py snapshot|prune FILE")
        return 2
    command, path = args
    try:
        registry = login(os.environ.get("IMAGE_NAME", ""), delete=command == "prune")
        if command == "snapshot":
            digests = reachable(registry)
            Path(path).write_text(json.dumps(digests), encoding="utf-8")
            log("info", f"Recorded {len(digests)} digest(s) reachable from tags.")
            return 0
        try:
            before = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PruneError("the registry snapshot cannot be read") from exc
        deleted, kept = prune(registry, before)
    except PruneError as exc:
        log("error", str(exc))
        return 1
    log("info", f"Replaced objects: {len(deleted)} deleted, {len(kept)} still referenced and kept.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
