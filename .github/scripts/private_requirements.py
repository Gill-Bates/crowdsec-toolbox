#!/usr/bin/env python3
#
# .github/scripts/private_requirements.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#
"""Splits the ``[project].dependencies`` of the tools into the private gillbates-* and all other requirements.

``private PYPROJECT...`` prints the union of the gillbates-* requirements (one per line, a package pinned
differently by two tools is an error). ``public PYPROJECT...`` prints every other requirement.
``wheels DIR PYPROJECT`` prints the wheel in DIR for each gillbates-* requirement of that one tool and fails
when one is missing, so a tool installs exactly its own packages from a shared wheel directory.
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

PREFIX = "gillbates-"
NAME = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def read_dependencies(pyproject: Path) -> list[str]:
    with pyproject.open("rb") as handle:
        # A manifest without a [project] table, such as the docs one, declares no runtime requirements.
        return list(tomllib.load(handle).get("project", {}).get("dependencies", []))


def requirement_name(requirement: str) -> str:
    match = NAME.match(requirement)
    if match is None:
        raise ValueError(f"cannot read a package name from {requirement!r}")
    return normalize(match.group(1))


def is_private(requirement: str) -> bool:
    return requirement_name(requirement).startswith(PREFIX)


def private_union(pyprojects: list[Path]) -> list[str]:
    """Return the sorted union of gillbates-* requirements; the same package pinned twice differently raises."""
    pinned: dict[str, str] = {}
    for pyproject in pyprojects:
        for requirement in filter(is_private, read_dependencies(pyproject)):
            name = requirement_name(requirement)
            if pinned.setdefault(name, requirement) != requirement:
                raise ValueError(
                    f"{name} is pinned differently by two tools: {pinned[name]!r} and {requirement!r} ({pyproject})"
                )
    return [pinned[name] for name in sorted(pinned)]


def public_requirements(pyprojects: list[Path]) -> list[str]:
    return [r for p in pyprojects for r in read_dependencies(p) if not is_private(r)]


def wheels_for(wheel_dir: Path, pyproject: Path) -> list[Path]:
    """Return the wheel of every gillbates-* requirement of one tool; a missing or ambiguous wheel raises."""
    available: dict[str, list[Path]] = {}
    for wheel in sorted(wheel_dir.glob("*.whl")):
        available.setdefault(normalize(wheel.name.split("-", 1)[0]), []).append(wheel)
    chosen = []
    for requirement in filter(is_private, read_dependencies(pyproject)):
        found = available.get(requirement_name(requirement), [])
        if len(found) != 1:
            raise ValueError(
                f"expected one wheel for {requirement_name(requirement)} in {wheel_dir}, found {len(found)}"
            )
        chosen.append(found[0])
    if not chosen:
        raise ValueError(f"{pyproject} lists no {PREFIX}* requirement")
    return chosen


def main(argv: list[str]) -> int:
    usage = "usage: private_requirements.py private PYPROJECT... | public PYPROJECT... | wheels DIR PYPROJECT"
    command, rest = (argv[1], argv[2:]) if len(argv) > 1 else ("", [])
    try:
        if command in {"private", "public"} and rest:
            paths = [Path(p) for p in rest]
            lines = private_union(paths) if command == "private" else public_requirements(paths)
            if command == "private" and not lines:
                raise ValueError("no gillbates-* requirement found")
        elif command == "wheels" and len(rest) == 2:
            lines = [str(p) for p in wheels_for(Path(rest[0]), Path(rest[1]))]
        else:
            print(usage, file=sys.stderr)
            return 2
    except (OSError, ValueError, KeyError, tomllib.TOMLDecodeError) as exc:
        print(f"✗ {exc}", file=sys.stderr)
        return 1
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
