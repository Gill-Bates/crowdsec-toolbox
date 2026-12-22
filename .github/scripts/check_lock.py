#!/usr/bin/env python3
#
# .github/scripts/check_lock.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#
"""Offline check that each TOOL_DIR's uv.lock still records its pyproject.toml; it resolves nothing."""

# `uv lock --check` fetches the private library repository, and pull request runs hold no token for it.

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path
from typing import Any
from urllib.parse import quote

PINNED = re.compile(r"(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)==(?P<version>[A-Za-z0-9.+!]+)")
GIT = re.compile(
    r"(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*) @ git\+(?P<url>[^@#?\s;]+)@(?P<tag>[^@#\s;]+)"
    r"#subdirectory=(?P<subdirectory>[^&#\s;]+)"
)


def _canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _entry(requirement: object) -> dict[str, str]:
    """Return the uv.lock metadata form of a requirement; any other shape fails instead of passing unchecked."""
    if isinstance(requirement, str):
        if match := PINNED.fullmatch(requirement):
            return {"name": _canonical(match["name"]), "specifier": f"=={match['version']}"}
        if match := GIT.fullmatch(requirement):
            source = f"{match['url']}?subdirectory={quote(match['subdirectory'], safe='')}&rev={match['tag']}"
            return {"name": _canonical(match["name"]), "git": source}
    message = f"unsupported requirement, extend check_lock.py: {requirement!r}"
    raise ValueError(message)


def _differences(label: str, manifest: list[dict[str, str]], lock: list[dict[str, Any]]) -> list[str]:
    wanted = sorted(sorted(entry.items()) for entry in manifest)
    recorded = sorted(sorted(entry.items()) for entry in lock)
    if wanted == recorded:
        return []
    changed = [dict(entry)["name"] for entry in wanted + recorded if (entry in wanted) != (entry in recorded)]
    return [f"{label} differ: {', '.join(sorted(set(changed)))}"]


def check(tool: Path) -> list[str]:
    """Return one line per disagreement between the manifest and the lock in TOOL."""
    manifest = tomllib.loads((tool / "pyproject.toml").read_text(encoding="utf-8"))
    lock = tomllib.loads((tool / "uv.lock").read_text(encoding="utf-8"))
    if "uv" in manifest.get("tool", {}) or "optional-dependencies" in manifest["project"]:
        return ["[tool.uv] and optional dependencies are unsupported, extend check_lock.py"]

    project = manifest["project"]
    name = _canonical(project["name"])
    roots = [package for package in lock["package"] if package["name"] == name]
    if len(roots) != 1:
        return [f"uv.lock holds no single root package {name}"]
    root = roots[0]
    problems = []
    if root["version"] != project["version"]:
        problems.append(f"version differs: pyproject.toml {project['version']}, uv.lock {root['version']}")

    metadata = root.get("metadata", {})
    groups = {"dependencies": [_entry(item) for item in project.get("dependencies", [])]}
    recorded = {"dependencies": metadata.get("requires-dist", [])}
    installed = {"dependencies": root.get("dependencies", [])}
    for group, items in manifest.get("dependency-groups", {}).items():
        groups[group] = [_entry(item) for item in items]
    recorded.update(metadata.get("requires-dev", {}))
    installed.update(root.get("dev-dependencies", {}))

    for group in sorted(groups.keys() | recorded.keys() | installed.keys()):
        wanted = groups.get(group, [])
        problems += _differences(f"{group}: requirements", wanted, recorded.get(group, []))
        names = [{"name": entry["name"]} for entry in wanted]
        problems += _differences(f"{group}: locked names", names, installed.get(group, []))
        for entry in wanted:
            locked = [package for package in lock["package"] if package["name"] == entry["name"]]
            if "git" in entry:
                sources = [package.get("source", {}).get("git", "").partition("#") for package in locked]
                if [(url, bool(commit)) for url, _, commit in sources] != [(entry["git"], True)]:
                    problems.append(f"{group}: {entry['name']} is not locked from the pinned git source")
            elif [f"=={package['version']}" for package in locked] != [entry["specifier"]]:
                problems.append(f"{group}: {entry['name']} is not locked at {entry['specifier']}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tools", nargs="+", type=Path, metavar="TOOL_DIR")
    failed = False
    for tool in parser.parse_args(argv).tools:
        try:
            problems = check(tool)
        except (OSError, KeyError, ValueError) as error:
            problems = [str(error)]
        for problem in problems:
            print(f"[ERROR] {tool.name}: {problem}", file=sys.stderr)
        failed = failed or bool(problems)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
