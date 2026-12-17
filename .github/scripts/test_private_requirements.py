#!/usr/bin/env python3
#
# .github/scripts/test_private_requirements.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#
"""Each image and the CI test jobs must install exactly the gillbates-* wheels their tool declares."""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import private_requirements as reqs

GEOIP = "gillbates-geoip @ git+https://github.com/Gill-Bates/python-libraries.git@gillbates-geoip-v0.15.1#subdirectory=packages/geoip"
LOGGING = "gillbates-logging @ git+https://github.com/Gill-Bates/python-libraries.git@gillbates-logging-v0.14.2#subdirectory=packages/logging"
GEOIP_WHEEL = "gillbates_geoip-0.15.1-cp314-cp314-linux_x86_64.whl"


def write_pyproject(directory: Path, name: str, dependencies: list[str]) -> Path:
    path = directory / name / "pyproject.toml"
    path.parent.mkdir()
    quoted = ", ".join(f'"{d}"' for d in dependencies)
    path.write_text(f'[project]\nname = "{name}"\nversion = "1.0.0"\ndependencies = [{quoted}]\n', encoding="utf-8")
    return path


class RequirementTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_union_deduplicates_and_public_keeps_the_rest(self):
        one = write_pyproject(self.root, "one", [GEOIP, "dnspython==2.8.0"])
        two = write_pyproject(self.root, "two", [LOGGING, GEOIP, "Gillbates_Extra==1"])
        self.assertEqual(reqs.private_union([one, two]), ["Gillbates_Extra==1", GEOIP, LOGGING])
        self.assertEqual(reqs.public_requirements([one, two]), ["dnspython==2.8.0"])

    def test_a_manifest_without_a_project_table_declares_nothing(self):
        one = write_pyproject(self.root, "one", [GEOIP, "dnspython==2.8.0"])
        docs = self.root / "docs" / "pyproject.toml"
        docs.parent.mkdir()
        docs.write_text('[dependency-groups]\ndefault = ["zensical==0.1.0"]\n', encoding="utf-8")
        self.assertEqual(reqs.private_union([docs, one]), [GEOIP])
        self.assertEqual(reqs.public_requirements([docs, one]), ["dnspython==2.8.0"])

    def test_the_same_package_pinned_differently_fails(self):
        one = write_pyproject(self.root, "one", [GEOIP])
        two = write_pyproject(self.root, "two", [GEOIP.replace("v0.15.1", "v0.16.0")])
        with self.assertRaisesRegex(ValueError, "pinned differently"):
            reqs.private_union([one, two])

    def test_wheels_for_picks_only_the_tools_own_wheels(self):
        tool = write_pyproject(self.root, "tool", [GEOIP, "dnspython==2.8.0"])
        wheels = self.root / "wheels"
        wheels.mkdir()
        for name in (GEOIP_WHEEL, "gillbates_logging-0.14.2-cp314-cp314-linux_x86_64.whl"):
            (wheels / name).write_bytes(b"")
        self.assertEqual([p.name for p in reqs.wheels_for(wheels, tool)], [GEOIP_WHEEL])

    def test_a_missing_or_duplicate_wheel_and_a_tool_without_private_packages_fail(self):
        tool = write_pyproject(self.root, "tool", [GEOIP])
        bare = write_pyproject(self.root, "bare", ["dnspython==2.8.0"])
        wheels = self.root / "wheels"
        wheels.mkdir()
        with self.assertRaisesRegex(ValueError, "found 0"):
            reqs.wheels_for(wheels, tool)
        for version in ("0.15.1", "0.15.2"):
            (wheels / f"gillbates_geoip-{version}-cp314-cp314-linux_x86_64.whl").write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "found 2"):
            reqs.wheels_for(wheels, tool)
        with self.assertRaisesRegex(ValueError, "lists no gillbates"):
            reqs.wheels_for(wheels, bare)


class EntryPointTests(unittest.TestCase):
    def run_main(self, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = reqs.main(["private_requirements.py", *argv])
        return code, out.getvalue()

    def test_usage_and_errors_exit_non_zero(self):
        self.assertEqual(self.run_main()[0], 2)
        self.assertEqual(self.run_main("wheels", "only-one-argument")[0], 2)
        self.assertEqual(self.run_main("private", "/nonexistent/pyproject.toml")[0], 1)

    def test_private_prints_one_requirement_per_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_pyproject(Path(tmp), "one", [LOGGING, GEOIP])
            self.assertEqual(self.run_main("private", str(path)), (0, f"{GEOIP}\n{LOGGING}\n"))


if __name__ == "__main__":
    unittest.main()
