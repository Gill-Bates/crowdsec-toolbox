#!/usr/bin/env python3
#
# .github/scripts/test_tool_list.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

import shutil
import tempfile
import unittest
from pathlib import Path

import private_wheels
import tool_list


def _make_tool(root: Path, directory: str, *, skip: str = "") -> None:
    for need in ("pyproject.toml", *tool_list.REQUIRED_FILES):
        if need != skip:
            path = root / directory / need
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("os, sys\n" if need.endswith(".txt") else "x\n", encoding="utf-8")


class ToolListTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)

    def test_real_tree_is_complete(self):
        self.assertTrue(tool_list.discover())

    def test_smoke_imports_cover_every_locked_private_package(self):
        for directory in tool_list.discover():
            locked = private_wheels.locked_packages(tool_list.ROOT / directory / "uv.lock", "gillbates-")
            listed = set(tool_list.smoke_imports(directory.removeprefix(tool_list.PREFIX)).split(", "))
            missing = {name.replace("-", "_") for name in locked} - listed
            self.assertFalse(missing, f"{directory}: smoke-imports.txt lacks {sorted(missing)}")

    def test_third_tool_joins_and_names_are_derived(self):
        _make_tool(self.root, "crowdsec-b-tool")
        _make_tool(self.root, "crowdsec-a")
        (self.root / "docs").mkdir()
        (self.root / "docs" / "pyproject.toml").write_text("x", encoding="utf-8")
        self.assertEqual(tool_list.image_names(self.root), ["a", "b-tool"])
        self.assertEqual(tool_list.smoke_imports("a", self.root), "os, sys")

    def test_incomplete_or_misnamed_tool_fails_clearly(self):
        _make_tool(self.root, "crowdsec-a", skip="docker/smoke-imports.txt")
        with self.assertRaisesRegex(tool_list.ToolListError, "smoke-imports.txt is missing"):
            tool_list.discover(self.root)
        _make_tool(self.root, "other")
        with self.assertRaisesRegex(tool_list.ToolListError, "crowdsec-<kebab-case-name>"):
            tool_list.discover(self.root)

    def test_unknown_tool_has_no_imports(self):
        _make_tool(self.root, "crowdsec-a")
        with self.assertRaisesRegex(tool_list.ToolListError, "unknown tool"):
            tool_list.smoke_imports("zzz", self.root)


if __name__ == "__main__":
    unittest.main()
