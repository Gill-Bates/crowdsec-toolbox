#!/usr/bin/env python3
#
# .github/scripts/test_check_private_packages.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#
"""The private gillbates-* packages must leave the image build as compiled, stripped code only."""

import contextlib
import io
import tempfile
import unittest
import zipfile
from pathlib import Path

import check_private_packages as allowlist

SO = "gillbates_geoip/_core.cpython-314-x86_64-linux-gnu.so"
PACKAGE = {
    "gillbates_geoip/__init__.py": b'"""Doc."""\nfrom ._core import lookup\n',
    "gillbates_geoip/py.typed": b"",
    SO: b"\x7fELF",
    "gillbates_geoip-0.10.0.dist-info/METADATA": b"License-Expression: LicenseRef-X\nLicense-File: LICENSE\n",
    "gillbates_geoip-0.10.0.dist-info/licenses/LICENSE": b"license text",
}


def elf_with_sections(names: list[str]) -> bytes:
    """Build a minimal little-endian ELF64 file whose section header table lists ``names``."""
    strtab = b"\0" + b"".join(n.encode() + b"\0" for n in names)
    offsets, pos = [], 1
    for n in names:
        offsets.append(pos)
        pos += len(n) + 1
    header = bytearray(0x40)
    header[:6] = b"\x7fELF\x02\x01"
    shoff = 0x40 + len(strtab)
    count = len(names) + 1
    header[0x28:0x30] = shoff.to_bytes(8, "little")
    header[0x3A:0x3E] = (64).to_bytes(2, "little") + count.to_bytes(2, "little")
    header[0x3E:0x40] = (count - 1).to_bytes(2, "little")
    table = bytearray(64 * count)
    for i, off in enumerate(offsets):
        table[64 * i : 64 * i + 4] = off.to_bytes(4, "little")
    # The last header is the section name table: sh_offset at +24, sh_size at +32.
    last = 64 * (count - 1)
    table[last + 24 : last + 32] = (0x40).to_bytes(8, "little")
    table[last + 32 : last + 40] = len(strtab).to_bytes(8, "little")
    return bytes(header) + strtab + bytes(table)


class AllowlistTests(unittest.TestCase):
    def test_compiled_module_stub_and_metadata_pass(self):
        for name in (SO, "gillbates_geoip/__init__.py", "gillbates_geoip/py.typed", *PACKAGE):
            self.assertIsNone(allowlist.file_problem(name, installed=False), name)

    def test_sources_and_stray_files_fail(self):
        for name in (
            "gillbates_geoip/core.py",
            "gillbates_geoip/core.pyx",
            "gillbates_geoip/core.c",
            "gillbates_geoip/__pycache__/x.cpython-314.pyc",
            "gillbates_geoip/_core.pyi",
            "gillbates_geoip/data.json",
            "stray.py",
        ):
            self.assertIsNotNone(allowlist.file_problem(name, installed=True), name)

    def test_nested_subpackage_follows_the_top_level_rules(self):
        sub = "gillbates_geoip/tr064/"
        for name in (sub + "__init__.py", sub + "py.typed", sub + "_x.cpython-314-x86_64-linux-gnu.so"):
            self.assertIsNone(allowlist.file_problem(name, installed=True), name)
        for name in (
            sub + "core.py",
            sub + "core.c",
            sub + "__pycache__/a.pyc",
            sub + "deeper/core.py",
            "gillbates_geoip/../evil/__init__.py",
            "gillbates_geoip/./__init__.py",
            "gillbates_geoip//__init__.py",
            "gillbates_geoip/-x/__init__.py",
        ):
            self.assertIsNotNone(allowlist.file_problem(name, installed=True), name)
        self.assertIsNone(allowlist.file_problem(sub + "deeper/__init__.py", installed=True))

    def test_pip_install_metadata_is_only_allowed_in_the_installed_tree(self):
        name = "gillbates_geoip-0.10.0.dist-info/INSTALLER"
        self.assertIsNone(allowlist.file_problem(name, installed=True))
        self.assertIsNotNone(allowlist.file_problem(name, installed=False))

    def test_init_may_only_reexport(self):
        self.assertEqual(allowlist.init_problems('"""Doc."""\nfrom ._core import lookup\n__all__ = ["lookup"]\n'), [])
        self.assertTrue(allowlist.init_problems("def lookup():\n    return 1\n"))
        self.assertTrue(allowlist.init_problems("import os\n"))
        self.assertTrue(allowlist.init_problems("from os import path\n"))

    def test_nested_init_and_so_get_the_content_checks(self):
        sub = "gillbates_geoip/tr064/"
        self.assertEqual(allowlist.read_checks(sub + "__init__.py", b"from ._x import y\n"), [])
        self.assertTrue(allowlist.read_checks(sub + "deeper/__init__.py", b"def f():\n    return 1\n"))
        so = sub + "_x.cpython-314-x86_64-linux-gnu.so"
        self.assertTrue(allowlist.read_checks(so, b"not an elf", require_stripped=True))

    def test_direct_url_must_start_with_the_local_wheel_prefix(self):
        name = "gillbates_geoip-0.10.0.dist-info/direct_url.json"
        self.assertEqual(allowlist.read_checks(name, b'{"url": "file:///tmp/libs-wheels/x.whl"}'), [])
        for bad in (b'{"url": "https://evil.invalid/?ref=file:///tmp/libs-wheels/"}', b"\xff", b"[]", b"{}"):
            self.assertTrue(allowlist.read_checks(name, bad), bad)


class StripTests(unittest.TestCase):
    def test_symbol_table_and_debug_sections_are_reported(self):
        self.assertEqual(allowlist.unstripped_sections(elf_with_sections([".text", ".shstrtab"])), [])
        found = allowlist.unstripped_sections(elf_with_sections([".text", ".symtab", ".debug_info", ".shstrtab"]))
        self.assertEqual(found, [".symtab", ".debug_info"])

    def test_non_elf_and_malformed_tables_report_a_problem_instead_of_raising(self):
        self.assertTrue(allowlist.unstripped_sections(b"not an elf"))
        header = b"\x7fELF\x02\x01" + bytes(0x40 - 6)
        self.assertTrue(allowlist.unstripped_sections(header[:0x30]))
        bad_table = bytearray(header)
        bad_table[0x28:0x30] = (0x1000).to_bytes(8, "little")
        bad_table[0x3A:0x3E] = (64).to_bytes(2, "little") + (1).to_bytes(2, "little")
        self.assertTrue(allowlist.unstripped_sections(bytes(bad_table)))

    def test_the_symbol_table_is_only_enforced_on_request(self):
        self.assertEqual(allowlist.read_checks(SO, b"not an elf"), [])
        self.assertTrue(allowlist.read_checks(SO, b"not an elf", require_stripped=True))


class LicenseAndAnalysisTests(unittest.TestCase):
    def analyse(self, files, **kwargs):
        return allowlist.analyse(files, installed=False, require_stripped=kwargs.get("require_stripped", False))

    def test_a_package_with_its_declared_licenses_passes(self):
        self.assertEqual(self.analyse(PACKAGE), ([], 1))

    def test_a_missing_or_undeclared_license_file_fails(self):
        missing = {k: v for k, v in PACKAGE.items() if not k.endswith("licenses/LICENSE")}
        self.assertTrue(any("missing" in p for p in self.analyse(missing)[0]))
        undeclared = {**PACKAGE, "gillbates_geoip-0.10.0.dist-info/METADATA": b"License-Expression: MIT\n"}
        self.assertTrue(any("no License-File" in p for p in self.analyse(undeclared)[0]))
        no_dist_info = {k: v for k, v in PACKAGE.items() if "dist-info" not in k}
        self.assertTrue(any("no dist-info" in p for p in self.analyse(no_dist_info)[0]))

    def test_a_source_module_next_to_the_compiled_one_fails(self):
        problems, _ = self.analyse({**PACKAGE, "gillbates_geoip/core.py": b"x = 1\n"})
        self.assertTrue(any("allowlist" in p for p in problems))

    def test_a_stub_with_logic_fails(self):
        stubless = {**PACKAGE, "gillbates_geoip/__init__.py": b"def f():\n    return 1\n"}
        self.assertTrue(any("not a re-export" in p for p in self.analyse(stubless)[0]))


class EntryPointTests(unittest.TestCase):
    def run_main(self, *argv: str) -> tuple[int, str]:
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = allowlist.main(["check_private_packages.py", *argv])
        return code, err.getvalue()

    def write_wheel(self, directory: Path, files: dict[str, bytes]) -> None:
        with zipfile.ZipFile(directory / "gillbates_geoip-0.10.0-cp314-cp314-linux_x86_64.whl", "w") as archive:
            for name, data in files.items():
                archive.writestr(name, data)

    def test_wheels_mode_passes_a_clean_wheel_and_rejects_an_unstripped_one(self):
        with tempfile.TemporaryDirectory(prefix="private-packages-test-") as tmp:
            directory = Path(tmp)
            self.write_wheel(directory, {**PACKAGE, SO: elf_with_sections([".text", ".shstrtab"])})
            self.assertEqual(self.run_main("--require-stripped", "wheels", tmp)[0], 0)
            self.write_wheel(directory, {**PACKAGE, SO: elf_with_sections([".text", ".symtab", ".shstrtab"])})
            code, err = self.run_main("--require-stripped", "wheels", tmp)
            self.assertEqual(code, 1)
            self.assertIn("not stripped", err)

    def test_tree_mode_rejects_sources_and_an_empty_tree(self):
        with tempfile.TemporaryDirectory(prefix="private-packages-test-") as tmp:
            root = Path(tmp)
            self.assertEqual(self.run_main("tree", tmp)[0], 1)
            for name, data in {**PACKAGE, "gillbates_geoip-0.10.0.dist-info/INSTALLER": b"pip\n"}.items():
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            self.assertEqual(self.run_main("tree", tmp)[0], 0)
            (root / "gillbates_geoip" / "core.py").write_text("x = 1\n", encoding="utf-8")
            code, err = self.run_main("tree", tmp)
            self.assertEqual(code, 1)
            self.assertIn("core.py", err)

    def test_bad_usage_exits_with_2(self):
        self.assertEqual(self.run_main("nonsense", "x")[0], 2)
        self.assertEqual(self.run_main()[0], 2)


if __name__ == "__main__":
    unittest.main()
