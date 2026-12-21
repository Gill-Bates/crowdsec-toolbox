#!/usr/bin/env python3
#
# .github/scripts/test_trivy_report.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

import contextlib
import io
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest.mock import patch

import trivy_report


def evaluate(arguments: list[str]) -> int:
    """Run the status command the way main() does, without its stdout reconfiguration."""
    try:
        return trivy_report.run_status(trivy_report.build_parser().parse_args(arguments))
    except trivy_report.ScanError as exc:
        print(f"{trivy_report.FAILED_PREFIX}{exc}")
        return 2


def vulnerability(ident: str, severity: str, fixed: str = "") -> dict:
    return {
        "VulnerabilityID": ident,
        "PkgName": "libc6",
        "InstalledVersion": "2.41",
        "FixedVersion": fixed,
        "Severity": severity,
    }


class FindingVerdictTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="trivy-verdict-test-")
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)

    def run_status(self, vulnerabilities: list[dict], ignore_text: str | None = None) -> tuple[int, str]:
        result = {
            "Target": "img (debian 13)",
            "Class": "os-pkgs",
            "Packages": [{"Name": "libc6"}],
            "Vulnerabilities": vulnerabilities,
        }
        report = self.root / "report.json"
        report.write_text(json.dumps({"SchemaVersion": 2, "Results": [result]}), encoding="utf-8")
        arguments = ["status", str(report), "--expect-class", "os-pkgs", "--fail-on-findings"]
        if ignore_text is not None:
            ignore = self.root / ".trivyignore"
            ignore.write_text(ignore_text, encoding="utf-8")
            arguments += ["--ignorefile", str(ignore)]
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
            status = evaluate(arguments)
        return status, output.getvalue()

    def test_fixable_critical_or_high_blocks_while_unfixed_is_only_counted(self):
        status, output = self.run_status([vulnerability("CVE-1", "HIGH", "2.42"), vulnerability("CVE-2", "CRITICAL")])
        self.assertEqual(status, 1)
        self.assertIn("0 CRITICAL, 1 HIGH with a fix available", output)
        self.assertIn("unfixed, not blocking: 1 CRITICAL", output)
        status, _ = self.run_status([vulnerability("CVE-2", "CRITICAL"), vulnerability("CVE-3", "MEDIUM", "9")])
        self.assertEqual(status, 0)

    def test_unexpired_ignore_entry_applies_and_is_counted(self):
        vulnerabilities = [vulnerability("CVE-1", "HIGH", "2.42")]
        with patch.object(trivy_report, "today", return_value=date(2026, 1, 1)):
            status, output = self.run_status(vulnerabilities, "CVE-1 exp:2026-06-01\n")
        self.assertEqual(status, 0)
        self.assertIn("ignored: 1", output)

    def test_expired_ignore_entry_no_longer_applies(self):
        with patch.object(trivy_report, "today", return_value=date(2026, 7, 1)):
            status, _ = self.run_status([vulnerability("CVE-1", "HIGH", "2.42")], "CVE-1 exp:2026-06-01\n")
        self.assertEqual(status, 1)

    def test_ignore_entry_without_expiry_is_a_scanner_failure(self):
        status, output = self.run_status([vulnerability("CVE-1", "HIGH", "2.42")], "CVE-1\n")
        self.assertEqual(status, 2)
        self.assertIn("exp:YYYY-MM-DD", output)

    def test_report_of_another_artifact_is_a_scanner_failure(self):
        report = {"ArtifactName": "registry.example/tool@sha256:aa"}
        self.assertIn("sha256:aa", trivy_report.prove_ref(report, "registry.example/tool@sha256:aa"))
        for wrong in (report, {}):
            with self.assertRaises(trivy_report.ScanError):
                trivy_report.prove_ref(wrong, "registry.example/tool@sha256:bb")

    def test_report_without_package_coverage_is_not_a_clean_scan(self):
        report = self.root / "empty.json"
        report.write_text(json.dumps({"SchemaVersion": 2, "Results": []}), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            status = evaluate(["status", str(report), "--expect-class", "os-pkgs"])
        self.assertEqual(status, 2)


class SecretScanEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="trivy-report-test-")
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)
        self.scan_input = self.root / "source"
        self.scan_input.mkdir()
        (self.scan_input / "app.py").write_text("print('safe')\n", encoding="utf-8")
        self.report = self.root / "report.json"
        self.report.write_text(json.dumps({"SchemaVersion": 2, "Results": []}), encoding="utf-8")
        self.log_file = self.root / "trivy.log"

    def _args(self):
        return trivy_report.build_parser().parse_args(
            [
                "status",
                str(self.report),
                "--expect-class",
                "secret",
                "--input",
                str(self.scan_input),
                "--log-file",
                str(self.log_file),
                "--summary-title",
                "Trivy source scan",
            ]
        )

    def test_clean_secret_report_describes_input_evidence_without_claiming_file_count(self):
        self.log_file.write_text(f"INFO {trivy_report.SCANNER_ENABLED_LOG_LINE}\n", encoding="utf-8")
        output = io.StringIO()
        log_output = io.StringIO()

        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(log_output):
            status = trivy_report.run_status(self._args())

        self.assertEqual(status, 0)
        self.assertIn(trivy_report.SCAN_EVIDENCE_NOTE, output.getvalue())
        self.assertIn(f"secret input: {self.scan_input} is present and non-empty", log_output.getvalue())

    def test_clean_secret_report_requires_nonempty_input(self):
        self.log_file.write_text(f"INFO {trivy_report.SCANNER_ENABLED_LOG_LINE}\n", encoding="utf-8")
        empty_input = self.root / "empty"
        empty_input.mkdir()
        args = self._args()
        args.input = empty_input

        with self.assertRaisesRegex(trivy_report.ScanError, "secret scan input missing or empty"):
            trivy_report.run_status(args)

    def test_unsupported_report_schema_is_rejected(self):
        self.report.write_text(json.dumps({"SchemaVersion": 3, "Results": []}), encoding="utf-8")

        with self.assertRaisesRegex(trivy_report.ScanError, "unsupported Trivy report SchemaVersion 3"):
            trivy_report.run_status(self._args())

    def test_secret_report_requires_enabled_scanner_log_line(self):
        self.log_file.write_text("INFO scan completed\n", encoding="utf-8")

        with self.assertRaisesRegex(trivy_report.ScanError, "lacks 'Secret scanning is enabled'"):
            trivy_report.run_status(self._args())


if __name__ == "__main__":
    unittest.main()
