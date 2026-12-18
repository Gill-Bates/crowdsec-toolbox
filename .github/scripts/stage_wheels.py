#!/usr/bin/env python3
#
# .github/scripts/stage_wheels.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#
"""Copies the wheels of one tool out of the verified wheel artifact into a fresh directory.

``stage_wheels.py ARTIFACT_ROOT OUT_DIR --lock LOCK`` selects, for every ``name==version`` line that
``private_wheels.py expected`` derives from LOCK, the one matching wheel in ``ARTIFACT_ROOT/wheels``.
A line that matches no or several files fails. Verify ARTIFACT_ROOT first; OUT_DIR must not exist.
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

from private_wheels import WHEEL_DIR, expected_distributions

PREFIX = "gillbates-"


def stage(artifact: Path, out: Path, lock: Path) -> list[str]:
    if out.exists():
        raise ValueError(f"{out} already exists")
    selected: list[Path] = []
    for line in expected_distributions(lock, PREFIX):
        name, _, version = line.partition("==")
        matches = sorted((artifact / WHEEL_DIR).glob(f"{name.replace('-', '_')}-{version}-*.whl"))
        if len(matches) != 1:
            raise ValueError(f"{line} matches {len(matches)} wheels in {artifact / WHEEL_DIR}")
        selected.append(matches[0])
    out.mkdir(parents=True)
    for path in selected:
        shutil.copy2(path, out / path.name)
    return [path.name for path in selected]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("artifact", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--lock", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        names = stage(args.artifact, args.out, args.lock)
    except (OSError, ValueError, KeyError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print("\n".join(names))
    return 0


if __name__ == "__main__":
    sys.exit(main())
