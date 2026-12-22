#!/usr/bin/env python3
#
# .github/scripts/test_shared_code.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Fail when the deliberately duplicated code of the two tools drifts apart.

Compare the definitions listed in SHARED by AST to catch behavior drift
independently of comments, formatting and docstrings.
"""

import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ABUSE = ROOT / "crowdsec-abuse-reporter" / "app"
METRICS = ROOT / "crowdsec-metrics-exporter" / "app"

# (abuse-reporter file, exporter file, names that must be identical)
SHARED = (
    ("banner.py", "banner.py", ("print_banner",)),
    (
        "config.py",
        "config.py",
        ("QUESTDB_DOWNSAMPLING_PROFILES",),
    ),
    ("crowdsec.py", "crowdsec.py", ("_format_lapi_auth_hint",)),
    ("metrics.py", "questdb.py", ("ensure_questdb_table", "_execute_retention")),
)


def _without_docstrings(node: ast.AST) -> ast.AST:
    """Drop docstrings from the node and everything nested in it, keeping the rest."""
    for child in ast.walk(node):
        if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) and ast.get_docstring(child):
            child.body = child.body[1:] or [ast.Pass()]
    return node


def _definitions(path: Path) -> dict[str, str]:
    """Map each top-level function, class and assigned name to its AST dump."""
    found: dict[str, str] = {}
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.FunctionDef | ast.ClassDef):
            found[node.name] = ast.dump(_without_docstrings(node))
        elif isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            found[node.targets[0].id] = ast.dump(node)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            found[node.target.id] = ast.dump(node)
    return found


class SharedCodeTest(unittest.TestCase):
    def test_duplicated_blocks_stay_identical(self):
        for abuse_file, metrics_file, names in SHARED:
            abuse = _definitions(ABUSE / abuse_file)
            metrics = _definitions(METRICS / metrics_file)
            for name in names:
                with self.subTest(file=abuse_file, name=name):
                    self.assertIn(name, abuse)
                    self.assertIn(name, metrics)
                    self.assertEqual(abuse[name], metrics[name], f"{name} differs between the tools")


if __name__ == "__main__":
    unittest.main()
