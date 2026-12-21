#!/usr/bin/env python3
#
# .github/scripts/tool_list.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""List the tools of the repository and read the values each tool owns.

A tool is a top-level ``crowdsec-<name>`` directory with a ``pyproject.toml``. It has to carry
``docker/Dockerfile``, ``docker/entrypoint.sh``, ``docker/smoke-imports.txt`` and ``CHANGELOG.md``,
so a new tool is either complete for release or fails here. Subcommands: ``list`` (directories as
JSON), ``names`` (image tool names as JSON), ``lines`` (directories, one per line) and
``smoke-imports NAME``.
"""

import argparse
import json
import re
import sys
from pathlib import Path

from ci_output import REPO_URL, log, print_header, write_outputs

__author__ = "Gill-Bates"

SCRIPT = Path(__file__).resolve()
HELP_URL = f"{REPO_URL}/blob/main/.github/scripts/{SCRIPT.name}"
ROOT = SCRIPT.parents[2]
PREFIX = "crowdsec-"
REQUIRED_FILES = ("docker/Dockerfile", "docker/entrypoint.sh", "docker/smoke-imports.txt", "CHANGELOG.md")
NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
IMPORTS_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*(, [A-Za-z_][A-Za-z0-9_.]*)*$")


class ToolListError(Exception):
    """The tool layout is incomplete or a tool name is unknown."""


def discover(root: Path = ROOT) -> list[str]:
    """Return the tool directories in sorted order; fail when a tool lacks a required file."""
    found = sorted(
        path.parent.name
        for path in root.glob("*/pyproject.toml")
        if not path.parent.name.startswith(".") and path.parent.name != "docs"
    )
    if not found:
        raise ToolListError("no tool (top-level directory with a pyproject.toml) found")
    problems = []
    for directory in found:
        name = directory.removeprefix(PREFIX)
        if not directory.startswith(PREFIX) or NAME_RE.fullmatch(name) is None:
            problems.append(f"{directory}: a tool directory is named {PREFIX}<kebab-case-name>")
            continue
        problems.extend(
            f"{directory}/{need} is missing" for need in REQUIRED_FILES if not (root / directory / need).is_file()
        )
    if problems:
        raise ToolListError("; ".join(problems))
    return found


def image_names(root: Path = ROOT) -> list[str]:
    """Return the tool names used in image tags, such as ``abuse-reporter``."""
    return [directory.removeprefix(PREFIX) for directory in discover(root)]


def smoke_imports(name: str, root: Path = ROOT) -> str:
    """Return the comma-separated modules the smoke test of one tool imports."""
    if name not in image_names(root):
        raise ToolListError(f"unknown tool: {name}")
    text = (root / f"{PREFIX}{name}" / "docker" / "smoke-imports.txt").read_text(encoding="utf-8").strip()
    if IMPORTS_RE.fullmatch(text) is None:
        raise ToolListError(f"{PREFIX}{name}/docker/smoke-imports.txt must hold comma-separated module names")
    return text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=(__doc__ or "").strip().splitlines()[0])
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root (default: this checkout)")
    parser.add_argument("--github-output", action="store_true", help="Also write `tools` and `names` outputs")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("list", "names", "lines"):
        sub.add_parser(command)
    sub.add_parser("smoke-imports").add_argument("name")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    print_header(SCRIPT, (__doc__ or "").strip().splitlines()[0], __author__, HELP_URL)
    try:
        directories = discover(args.root)
        names = [directory.removeprefix(PREFIX) for directory in directories]
        if args.github_output:
            write_outputs({"tools": json.dumps(directories), "names": json.dumps(names)})
        if args.command == "list":
            print(json.dumps(directories))
        elif args.command == "names":
            print(json.dumps(names))
        elif args.command == "lines":
            print("\n".join(directories))
        else:
            print(smoke_imports(args.name, args.root))
    except (ToolListError, OSError) as exc:
        log("error", str(exc))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
