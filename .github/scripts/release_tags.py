#!/usr/bin/env python3
#
# .github/scripts/release_tags.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Publish, verify and clean up the Docker Hub release tags of both tools.

Subcommands: ``publish`` (version tags, then `-latest` when stable and newest), ``delete-fragments``
(declared `<tool>-<version>-<arch>` tags), ``prune`` (older releases after a verified `-latest`) and
``push-image`` and ``resolve-published`` (the platform digests behind each `<tool>-latest`).
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import tool_list
from ci_output import REPO_URL, log, print_header, write_outputs

__author__ = "Gill-Bates"
SCRIPT = Path(__file__).resolve()
HELP_URL = f"{REPO_URL}/blob/main/.github/scripts/{SCRIPT.name}"

TOOLS = tuple(tool_list.image_names())
ARCHES = ("amd64", "arm64")
VERSION_RE = re.compile(r"^([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$")
NAMESPACE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
IMAGE_ID_RE = DIGEST_RE
PUSH_TIMEOUT_SECONDS = 1800
TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
DOCKERHUB_LOGIN_URL = "https://hub.docker.com/v2/users/login/"
RETRYABLE_STATUS = {429, 500, 502, 503, 504}
REQUEST_TIMEOUT_SECONDS = 15
REQUEST_ATTEMPTS = 5
DOCKER_ATTEMPTS = 3
RETRY_DELAY_SECONDS = 2
MAX_TAG_PAGES = 10_000
PRUNE_POLL_ATTEMPTS = 12
PRUNE_POLL_SECONDS = 5
INSPECT_FORMAT = "{{json .Manifest}}"
VersionKey = tuple[tuple[int, int, int], tuple[int, tuple[tuple[int, int, str], ...]]]


class _DockerHubRedirectHandler(HTTPRedirectHandler):
    def redirect_request(
        self,
        request: Request,
        fp: Any,
        code: int,
        message: str,
        headers: Any,
        new_url: str,
    ) -> Request | None:
        try:
            destination = urlsplit(new_url)
            port = destination.port
        except ValueError:
            return None
        if destination.scheme != "https" or destination.hostname != "hub.docker.com" or port not in (None, 443):
            return None
        return super().redirect_request(request, fp, code, message, headers, new_url)


_DOCKERHUB_OPENER = build_opener(_DockerHubRedirectHandler())


class ReleaseTagsError(Exception):
    """A release tag listing, publication, or deletion could not be verified."""


def version_key(version: str) -> VersionKey | None:
    """Return the repository's sortable release key, or None for non-version tags."""
    match = VERSION_RE.fullmatch(version)
    if match is None:
        return None
    release = tuple(int(part) for part in match.group(1).split("."))
    if len(release) == 2:
        release += (0,)
    suffix = match.group(2)
    if suffix is None:
        return release, (1, ())
    identifiers = tuple((0, int(part), "") if part.isdigit() else (1, 0, part) for part in suffix.split("."))
    return release, (0, identifiers)


def release_tag_key(tag: str) -> VersionKey | None:
    """Ignore moving, candidate and architecture tags when parsing releases."""
    for tool in TOOLS:
        prefix = f"{tool}-"
        if tag.startswith(prefix):
            version = tag.removeprefix(prefix)
            break
    else:
        return None
    if version == "latest" or version.rsplit("-", 1)[-1] in ARCHES:
        return None
    return version_key(version)


def _stable_release_tag_key(tag: str) -> VersionKey | None:
    """Return a key only for stable releases, which are the candidates for `latest`."""
    if any(tag.startswith(f"{tool}-") and "-" in tag.removeprefix(f"{tool}-") for tool in TOOLS):
        return None
    return release_tag_key(tag)


def newer_stable_release_tags(version: str, published_tags: list[str] | tuple[str, ...]) -> list[str]:
    """Return newer stable releases, which alone determine whether `latest` moves."""
    current = version_key(version)
    if current is None:
        raise ReleaseTagsError(f"unparseable release version: {version}")
    return sorted(
        tag for tag in set(published_tags) if (key := _stable_release_tag_key(tag)) is not None and key > current
    )


def expected_manifest(digest_dir: Path, tool: str) -> dict[str, str]:
    if tool not in TOOLS:
        raise ReleaseTagsError(f"unsupported tool: {tool}")
    expected: dict[str, str] = {}
    for arch in ARCHES:
        path = digest_dir / f"{tool}-{arch}"
        try:
            digest = path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ReleaseTagsError(f"digest artifact for {tool}/{arch} is missing") from exc
        if DIGEST_RE.fullmatch(digest) is None:
            raise ReleaseTagsError(f"digest artifact for {tool}/{arch} is invalid")
        expected[f"linux/{arch}"] = digest
    return expected


def parse_manifest_inspection(output: str) -> tuple[str, dict[str, str]]:
    """Parse imagetools index digest and the platform child digests it reports."""
    try:
        manifest = json.loads(output)
    except json.JSONDecodeError as exc:
        raise ReleaseTagsError("registry index inspection returned invalid JSON") from exc
    if not isinstance(manifest, dict):
        raise ReleaseTagsError("registry index inspection did not return a manifest object")
    index_digest = manifest.get("digest")
    descriptors = manifest.get("manifests")
    if not isinstance(index_digest, str) or DIGEST_RE.fullmatch(index_digest) is None:
        raise ReleaseTagsError("registry index has no valid manifest digest")
    return index_digest, _platform_entries(descriptors)


def parse_dry_run_index(output: str) -> dict[str, str]:
    """Parse the raw OCI index `imagetools create --dry-run` prints instead of writing it."""
    try:
        index = json.loads(output)
    except json.JSONDecodeError as exc:
        raise ReleaseTagsError("imagetools dry run returned invalid JSON") from exc
    if not isinstance(index, dict):
        raise ReleaseTagsError("imagetools dry run did not return an index object")
    return _platform_entries(index.get("manifests"))


def _platform_entries(descriptors: object) -> dict[str, str]:
    if not isinstance(descriptors, list):
        raise ReleaseTagsError("registry index has no manifest list")
    entries: dict[str, str] = {}
    for descriptor in descriptors:
        if not isinstance(descriptor, dict):
            raise ReleaseTagsError("registry index returned a malformed manifest descriptor")
        platform = descriptor.get("platform")
        digest = descriptor.get("digest")
        if not isinstance(platform, dict) or not isinstance(digest, str):
            raise ReleaseTagsError("registry index returned a malformed platform entry")
        architecture = platform.get("architecture")
        operating_system = platform.get("os")
        if architecture == "unknown" and operating_system == "unknown":
            continue
        if not isinstance(architecture, str) or not isinstance(operating_system, str):
            raise ReleaseTagsError("registry index returned a malformed platform entry")
        platform_name = f"{operating_system}/{architecture}"
        if platform_name in entries:
            raise ReleaseTagsError(f"registry index contains duplicate platform {platform_name}")
        if DIGEST_RE.fullmatch(digest) is None:
            raise ReleaseTagsError(f"registry index contains an invalid digest for {platform_name}")
        entries[platform_name] = digest
    return entries


def parse_push_digest(output: str) -> str:
    """Extract the digest reported after Docker successfully pushes an image."""
    matches = re.findall(r"^[^\r\n]*digest: (sha256:[0-9a-f]{64})(?:\s|$)", output, re.MULTILINE)
    if len(set(matches)) != 1:
        raise ReleaseTagsError("Docker push output did not report one image digest")
    return matches[0]


def verify_manifest(expected: dict[str, str], actual: dict[str, str], reference: str) -> None:
    if actual != expected:
        expected_text = ", ".join(f"{key}={value}" for key, value in sorted(expected.items()))
        actual_text = ", ".join(f"{key}={value}" for key, value in sorted(actual.items())) or "none"
        raise ReleaseTagsError(f"index {reference} does not match the build digests: {actual_text} != {expected_text}")


def _stderr_tail(stderr: str) -> str:
    """Last 300 characters of the docker error output on one line, so a failure names its cause."""
    return " ".join(stderr.split())[-300:] or "no error output"


def docker_command(arguments: list[str], *, input_text: str | None = None, timeout: int = 180) -> str:
    # Every command used here is idempotent, so a registry hiccup is repeated instead of failing the release.
    failure = ""
    for attempt in range(DOCKER_ATTEMPTS):
        try:
            result = subprocess.run(
                ["docker", *arguments],
                input=input_text,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ReleaseTagsError(f"Docker command failed ({exc.__class__.__name__})") from exc
        if result.returncode == 0:
            return result.stdout.strip()
        failure = f"exit code {result.returncode}: {_stderr_tail(result.stderr)}"
        if attempt < DOCKER_ATTEMPTS - 1:
            log("warning", f"Docker command failed with {failure}; retrying.")
            time.sleep(RETRY_DELAY_SECONDS * (attempt + 1))
    raise ReleaseTagsError(f"Docker command failed with {failure}")


def inspect_manifest(reference: str) -> tuple[str, dict[str, str]]:
    output = docker_command(["buildx", "imagetools", "inspect", reference, "--format", INSPECT_FORMAT])
    return parse_manifest_inspection(output)


def tag_manifest(image: str, tag: str, digest: str) -> None:
    docker_command(["buildx", "imagetools", "create", "--tag", f"{image}:{tag}", f"{image}@{digest}"])


def _request_json(
    url: str,
    *,
    headers: dict[str, str],
    body: bytes | None = None,
    method: str | None = None,
    attempts: int = REQUEST_ATTEMPTS,
) -> tuple[int, dict[str, Any] | None]:
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise ReleaseTagsError("Docker Hub API URL is malformed") from exc
    if (
        parsed.scheme != "https"
        or parsed.hostname != "hub.docker.com"
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
    ):
        raise ReleaseTagsError("Docker Hub API URL is not an approved HTTPS endpoint")
    request = Request(url, data=body, headers=headers)  # noqa: S310 URL was restricted to HTTPS hub.docker.com above
    if method is not None:
        request.method = method
    for attempt in range(attempts):
        try:
            with _DOCKERHUB_OPENER.open(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
                raw = response.read()
                # A successful DELETE answers 202/204 without a body.
                if not raw.strip():
                    return response.status, None
                try:
                    payload = json.loads(raw)
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise ReleaseTagsError("Docker Hub API returned invalid JSON") from exc
                return response.status, payload if isinstance(payload, dict) else None
        except HTTPError as exc:
            if exc.code == 404:
                return exc.code, None
            if exc.code not in RETRYABLE_STATUS or attempt == attempts - 1:
                raise ReleaseTagsError(f"Docker Hub API returned HTTP {exc.code}") from exc
        except (OSError, TimeoutError, URLError) as exc:
            if attempt == attempts - 1:
                raise ReleaseTagsError(f"Docker Hub API request failed ({exc.__class__.__name__})") from exc
        time.sleep(RETRY_DELAY_SECONDS * (attempt + 1))
    raise ReleaseTagsError("Docker Hub API request exhausted retries")


def dockerhub_token(username: str, password: str) -> str:
    if NAMESPACE_RE.fullmatch(username) is None or not password:
        raise ReleaseTagsError("Docker Hub credentials are missing or malformed")
    status, login = _request_json(
        DOCKERHUB_LOGIN_URL,
        headers={"Content-Type": "application/json"},
        body=json.dumps({"username": username, "password": password}).encode("utf-8"),
        attempts=1,
    )
    token = login.get("token") or login.get("access_token") if login else None
    if status != 200 or not isinstance(token, str) or not token:
        raise ReleaseTagsError(f"Docker Hub login failed (HTTP {status})")
    return token


def _tags_url(username: str, tag: str = "") -> str:
    if NAMESPACE_RE.fullmatch(username) is None or (tag and TAG_RE.fullmatch(tag) is None):
        raise ReleaseTagsError("Docker Hub request got a malformed namespace or tag")
    base = f"https://hub.docker.com/v2/namespaces/{username}/repositories/crowdsec-toolbox/tags"
    return f"{base}/{tag}" if tag else base


def list_tag_digests(username: str, password: str) -> dict[str, str | None]:
    """Complete tag listing with digests; any incomplete answer raises (fail closed)."""
    token = dockerhub_token(username, password)
    base = _tags_url(username)
    next_url = f"{base}?page_size=100"
    visited: set[str] = set()
    tags: dict[str, str | None] = {}
    while next_url:
        parsed = urlsplit(next_url)
        if parsed.scheme != "https" or parsed.netloc != "hub.docker.com" or parsed.path != urlsplit(base).path:
            raise ReleaseTagsError("Docker Hub returned an unexpected pagination URL")
        if next_url in visited or len(visited) >= MAX_TAG_PAGES:
            raise ReleaseTagsError("Docker Hub tag listing pagination did not finish")
        visited.add(next_url)
        status, page = _request_json(next_url, headers={"Authorization": f"Bearer {token}"})
        if status != 200 or page is None:
            raise ReleaseTagsError(f"Docker Hub tag listing failed (HTTP {status})")
        results = page.get("results")
        if not isinstance(results, list):
            raise ReleaseTagsError("Docker Hub tag listing has no results array")
        for result in results:
            if not isinstance(result, dict) or not isinstance(result.get("name"), str):
                raise ReleaseTagsError("Docker Hub returned a malformed tag entry")
            digest = result.get("digest")
            tags[result["name"]] = digest if isinstance(digest, str) and DIGEST_RE.fullmatch(digest) else None
        page_next = page.get("next")
        if page_next in (None, "", "null"):
            next_url = ""
        elif isinstance(page_next, str):
            next_url = page_next
        else:
            raise ReleaseTagsError("Docker Hub returned a malformed pagination cursor")
    return tags


def list_published_tags(username: str, password: str) -> list[str]:
    return list(list_tag_digests(username, password))


def index_sources(image: str, expected: dict[str, str]) -> list[str]:
    return [f"{image}@{expected[f'linux/{arch}']}" for arch in ARCHES]


def dry_run_index(image: str, tag: str, sources: list[str]) -> dict[str, str]:
    output = docker_command(["buildx", "imagetools", "create", "--dry-run", "--tag", f"{image}:{tag}", *sources])
    return parse_dry_run_index(output)


def create_index(image: str, tag: str, sources: list[str]) -> None:
    docker_command(["buildx", "imagetools", "create", "--tag", f"{image}:{tag}", *sources])


def publish_latest_tag(
    image: str,
    tool: str,
    index_digest: str,
    expected: dict[str, str],
    *,
    inspect: Callable[[str], tuple[str, dict[str, str]]],
    tag: Callable[[str, str, str], None],
) -> None:
    latest_tag = f"{tool}-latest"
    tag(image, latest_tag, index_digest)
    latest_digest, latest_entries = inspect(f"{image}:{latest_tag}")
    verify_manifest(expected, latest_entries, f"{image}:{latest_tag}")
    if latest_digest != index_digest:
        raise ReleaseTagsError(f"latest tag {latest_tag} does not reference the verified version index")
    log("info", f"Moved {latest_tag} to the verified version index.")


def publish_release(
    image: str,
    version: str,
    digest_dir: Path,
    *,
    dry_run: Callable[[str, str, list[str]], dict[str, str]],
    create: Callable[[str, str, list[str]], None],
    inspect: Callable[[str], tuple[str, dict[str, str]]],
    list_tags: Callable[[], list[str]],
    tag: Callable[[str, str, str], None],
    published: dict[str, str] | None = None,
) -> bool:
    """Write every version tag, then the `-latest` tags when stable and newest; True when they moved.

    ``published`` receives the index digest of each tool's version tag.
    """
    if version_key(version) is None:
        raise ReleaseTagsError(f"unparseable release version: {version}")
    expected_by_tool = {tool: expected_manifest(digest_dir, tool) for tool in TOOLS}
    # Both indexes are checked before the first public write, so one tag still releases both tools or neither.
    for tool in TOOLS:
        entries = dry_run(image, f"{tool}-{version}", index_sources(image, expected_by_tool[tool]))
        verify_manifest(expected_by_tool[tool], entries, f"{image}:{tool}-{version} (dry run)")

    index_digests: dict[str, str] = {}
    for tool in TOOLS:
        version_tag = f"{tool}-{version}"
        reference = f"{image}:{version_tag}"
        # Written unconditionally: a rebuild of a published version replaces its image.
        create(image, version_tag, index_sources(image, expected_by_tool[tool]))
        index_digest, entries = inspect(reference)
        verify_manifest(expected_by_tool[tool], entries, reference)
        index_digests[tool] = index_digest
        if published is not None:
            published[tool] = index_digest
        log("info", f"Published and verified {version_tag} ({index_digest}).")

    if "-" in version:
        log("info", f"Skipped -latest tags for prerelease {version}.")
        return False
    newer = newer_stable_release_tags(version, list_tags())
    if newer:
        log("info", f"Newer stable releases exist ({', '.join(newer)}); {version} does not move -latest.")
        return False
    for tool in TOOLS:
        publish_latest_tag(image, tool, index_digests[tool], expected_by_tool[tool], inspect=inspect, tag=tag)
    return True


def parse_fragment_intents(intent_dir: Path) -> list[tuple[str, str]]:
    """Read the `<tool>-<arch>` intent files the build legs declared before their push."""
    if not intent_dir.is_dir():
        return []
    intents: list[tuple[str, str]] = []
    for path in sorted(intent_dir.iterdir()):
        tool, _, arch = path.name.rpartition("-")
        if tool not in TOOLS or arch not in ARCHES:
            raise ReleaseTagsError(f"unexpected fragment intent {path.name}")
        intents.append((tool, arch))
    return intents


def delete_fragments(username: str, password: str, version: str, intents: list[tuple[str, str]]) -> list[str]:
    """Delete each declared fragment tag; 404 is fine, any other failure raises."""
    if not intents:
        log("info", "No fragment tag was declared; nothing to delete.")
        return []
    if version_key(version) is None:
        raise ReleaseTagsError(f"unparseable release version: {version}")
    token = dockerhub_token(username, password)
    deleted: list[str] = []
    for tool, arch in intents:
        fragment = f"{tool}-{version}-{arch}"
        status, _ = _request_json(
            _tags_url(username, fragment), headers={"Authorization": f"Bearer {token}"}, method="DELETE"
        )
        if status == 404:
            log("info", f"Fragment tag {fragment} is already absent.")
        elif status in (200, 202, 204):
            log("info", f"Deleted fragment tag {fragment}.")
            deleted.append(fragment)
        else:
            raise ReleaseTagsError(f"deleting fragment tag {fragment} returned HTTP {status}")
    return deleted


def is_legacy_candidate(tag: str) -> bool:
    """Candidate tags of the former promotion pipeline, which no run writes any more."""
    return any(re.fullmatch(rf"{re.escape(tool)}-candidate-[0-9]+", tag) for tool in TOOLS)


def _older_release_tag(tag: str, current: VersionKey) -> bool:
    for tool in TOOLS:
        if tag.startswith(f"{tool}-"):
            rest = tag.removeprefix(f"{tool}-")
            break
    else:
        return False
    base, _, arch = rest.rpartition("-")
    key = version_key(base) if arch in ARCHES else version_key(rest)
    return key is not None and key < current


def select_deletions(version: str, tags: dict[str, str | None]) -> list[str]:
    """Older releases and their fragments plus legacy candidates; nothing for a prerelease or when newer exist."""
    current = version_key(version)
    if current is None:
        raise ReleaseTagsError(f"unparseable release version: {version}")
    if "-" in version:
        log("info", f"{version} is a prerelease; no older release is deleted.")
        return []
    newer = sorted(tag for tag in tags if (key := release_tag_key(tag)) is not None and key > current)
    if newer:
        log("info", f"Newer releases exist ({', '.join(newer)}); no release is deleted.")
        return []
    for tool in TOOLS:
        version_digest = tags.get(f"{tool}-{version}")
        if version_digest is None or tags.get(f"{tool}-latest") != version_digest:
            raise ReleaseTagsError(f"{tool}-{version} and {tool}-latest are not one verified image; nothing deleted")
    return sorted(tag for tag in tags if is_legacy_candidate(tag) or _older_release_tag(tag, current))


def _wait_gone(username: str, token: str, tag: str) -> None:
    for _ in range(PRUNE_POLL_ATTEMPTS):
        status, _ = _request_json(_tags_url(username, tag), headers={"Authorization": f"Bearer {token}"})
        if status == 404:
            return
        time.sleep(PRUNE_POLL_SECONDS)
    raise ReleaseTagsError(f"tag {tag} is still listed after its deletion")


def prune_releases(username: str, password: str, version: str) -> list[str]:
    doomed = select_deletions(version, list_tag_digests(username, password))
    if not doomed:
        log("info", "No older release tag to delete.")
        return []
    token = dockerhub_token(username, password)
    for tag in doomed:
        status, _ = _request_json(
            _tags_url(username, tag), headers={"Authorization": f"Bearer {token}"}, method="DELETE"
        )
        if status not in (200, 202, 204, 404):
            raise ReleaseTagsError(f"deleting {tag} returned HTTP {status}")
        _wait_gone(username, token, tag)
        log("info", f"Deleted: {tag}")
    return doomed


def _require_env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise ReleaseTagsError(f"missing required environment variable {name}")
    return value


def local_image_id(reference: str) -> str:
    image_id = docker_command(["image", "inspect", "--format", "{{.Id}}", reference])
    if IMAGE_ID_RE.fullmatch(image_id) is None:
        raise ReleaseTagsError(f"unexpected image ID for {reference}: {image_id!r}")
    return image_id


def run_push_image() -> int:
    """Push the image that was smoke-tested and scanned, and record the digest this push reports."""
    reference = f"{_require_env('IMAGE_NAME')}:{_require_env('IMAGE_TAG')}"
    expected = _require_env("EXPECTED_IMAGE_ID")
    if IMAGE_ID_RE.fullmatch(expected) is None:
        raise ReleaseTagsError(f"{expected!r} is not an image ID")
    current = local_image_id(reference)
    if current != expected:
        raise ReleaseTagsError(f"{reference} is {current}, expected the scanned image {expected}")
    digest = parse_push_digest(docker_command(["push", reference], timeout=PUSH_TIMEOUT_SECONDS))
    digest_file = Path(_require_env("DIGEST_FILE"))
    digest_file.parent.mkdir(parents=True, exist_ok=True)
    digest_file.write_text(digest, encoding="utf-8")
    log("info", f"Pushed {reference} (image {current}) -> {digest}.")
    return 0


def _docker_login(username: str, password: str) -> None:
    try:
        login = subprocess.run(
            ["docker", "login", "--username", username, "--password-stdin"],
            input=f"{password}\n",
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ReleaseTagsError(f"Docker Hub login failed ({exc.__class__.__name__})") from exc
    if login.returncode != 0:
        raise ReleaseTagsError(f"Docker Hub login failed with exit code {login.returncode}")


def _docker_logout() -> None:
    try:
        logout = subprocess.run(
            ["docker", "logout", "docker.io"], capture_output=True, text=True, timeout=30, check=False
        )
    except OSError, subprocess.SubprocessError:
        log("warning", "Docker Hub logout could not complete.")
    else:
        if logout.returncode != 0:
            log("warning", "Docker Hub logout returned a non-zero status.")


def run_publish() -> int:
    version = _require_env("VERSION")
    username = _require_env("DOCKERHUB_USERNAME")
    password = _require_env("DOCKERHUB_TOKEN")
    image = _require_env("IMAGE_NAME")
    digest_dir = Path(_require_env("DIGEST_DIR"))
    for tool in TOOLS:
        expected_manifest(digest_dir, tool)
    published: dict[str, str] = {}
    _docker_login(username, password)
    try:
        latest_published = publish_release(
            image,
            version,
            digest_dir,
            dry_run=dry_run_index,
            create=create_index,
            inspect=inspect_manifest,
            list_tags=lambda: list_published_tags(username, password),
            tag=tag_manifest,
            published=published,
        )
    finally:
        _docker_logout()
    write_outputs(
        {
            "latest_published": str(latest_published).lower(),
            "attest_matrix": json.dumps({"include": [{"tool": t, "digest": d} for t, d in published.items()]}),
        }
    )
    return 0


def resolve_published(
    image: str, inspect: Callable[[str], tuple[str, dict[str, str]]]
) -> tuple[list[dict[str, str]], list[str]]:
    """Resolve each `<tool>-latest` to its platform digests; returns (scan rows, problems)."""
    rows: list[dict[str, str]] = []
    problems: list[str] = []
    for tool in TOOLS:
        reference = f"{image}:{tool}-latest"
        try:
            index_digest, entries = inspect(reference)
        except ReleaseTagsError as exc:
            problems.append(f"{tool}: no published image ({reference}): {exc}")
            continue
        absent = [f"linux/{arch}" for arch in ARCHES if f"linux/{arch}" not in entries]
        if absent:
            problems.append(f"{tool}: {reference} lacks {', '.join(absent)}")
            continue
        for platform, digest in sorted(entries.items()):
            rows.append(
                {
                    "tool": tool,
                    "arch": platform.removeprefix("linux/").replace("/", "-"),
                    "digest": digest,
                    "index_digest": index_digest,
                }
            )
    return rows, problems


def run_resolve_published() -> int:
    rows, problems = resolve_published(_require_env("IMAGE_NAME"), inspect_manifest)
    for problem in problems:
        log("error", problem)
    for row in rows:
        log("info", f"{row['tool']} {row['arch']}: {row['digest']} (index {row['index_digest']})")
    write_outputs(
        {"matrix": json.dumps({"include": rows}), "has_rows": str(bool(rows)).lower(), "problems": "; ".join(problems)}
    )
    return 0


def run_delete_fragments() -> int:
    intents = parse_fragment_intents(Path(_require_env("INTENT_DIR")))
    if not intents:
        log("info", "No fragment tag was declared; nothing to delete.")
        return 0
    delete_fragments(
        _require_env("DOCKERHUB_USERNAME"), _require_env("DOCKERHUB_TOKEN"), _require_env("VERSION"), intents
    )
    return 0


def run_prune() -> int:
    prune_releases(_require_env("DOCKERHUB_USERNAME"), _require_env("DOCKERHUB_TOKEN"), _require_env("VERSION"))
    return 0


COMMANDS: dict[str, Callable[[], int]] = {
    "publish": run_publish,
    "delete-fragments": run_delete_fragments,
    "prune": run_prune,
    "push-image": run_push_image,
    "resolve-published": run_resolve_published,
}


def main(argv: list[str] | None = None) -> int:
    sys.stdout.reconfigure(line_buffering=True)
    description = (__doc__ or "").strip().splitlines()[0]
    print_header(SCRIPT, description, __author__, HELP_URL)
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("command", choices=tuple(COMMANDS))
    args = parser.parse_args(argv)
    try:
        return COMMANDS[args.command]()
    except ReleaseTagsError as exc:
        log("error", str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
