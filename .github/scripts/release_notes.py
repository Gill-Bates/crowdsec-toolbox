#!/usr/bin/env python3
#
# .github/scripts/release_notes.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Compose one GitHub release note from both tool changelogs, Trivy reports and cloc output."""

import argparse
import sys
from pathlib import Path

import trivy_report
from ci_output import REPO_URL, log, print_header
from release_tags import VERSION_RE

__author__ = "Gill-Bates"
SCRIPT = Path(__file__).resolve()
HELP_URL = f"{REPO_URL}/blob/main/.github/scripts/{SCRIPT.name}"


class ReleaseNotesError(Exception):
    """A release note cannot be assembled from the requested version inputs."""


def extract_release_section(changelog: str, version: str, source: str) -> tuple[str, str]:
    """Return the dated changelog heading and body for one release version."""
    heading_prefix = f"## [{version}] - "
    lines = changelog.splitlines()
    starts = [index for index, line in enumerate(lines) if line.startswith(heading_prefix)]
    if len(starts) != 1:
        raise ReleaseNotesError(f"{source}: expected one dated heading for version {version}")

    start = starts[0]
    # The older versions sit in a <details> block; its opening tag ends the section too.
    boundaries = ("## [", "<details", "</details")
    end = next(
        (index for index in range(start + 1, len(lines)) if lines[index].startswith(boundaries)),
        len(lines),
    )
    body = "\n".join(lines[start + 1 : end]).strip()
    if not body:
        raise ReleaseNotesError(f"{source}: version {version} has an empty changelog section")
    return lines[start], body


def render_trivy_section(reports: list[tuple[str, Path]]) -> str:
    """Render one verdict row per scanned image; an invalid report stops the release notes."""
    if not reports:
        raise ReleaseNotesError("no Trivy report given")
    rows = []
    for label, path in reports:
        try:
            report = trivy_report.load_report(path)
            trivy_report.prove_coverage(report, ["os-pkgs", "lang-pkgs"], None)
        except trivy_report.ScanError as error:
            raise ReleaseNotesError(f"Trivy report for {label}: {error}") from error
        ignorefile = Path(".trivyignore")
        ignores = trivy_report.load_ignores(ignorefile) if ignorefile.is_file() else frozenset()
        findings = trivy_report.collect_findings(report, ignores)
        packages = sum(
            len(result["Packages"])
            for result in trivy_report.results_of(report)
            if result.get("Class") in ("os-pkgs", "lang-pkgs") and isinstance(result.get("Packages"), list)
        )
        verdict = trivy_report.verdict_line(findings, vuln_scan=True)
        rows.append(f"| `{label}` | {verdict} | {packages} |")
    header = ["| Image | Result | Packages scanned |", "|---|---|---|"]
    return "\n".join([*header, *rows, "", trivy_report.SCOPE_LINE])


def compose_release_notes(
    version: str,
    changelogs: dict[str, str],
    cloc: str,
    trivy_reports: list[tuple[str, Path]],
) -> str:
    """Combine matching tool sections (keyed by tool name), the Trivy verdicts and the cloc statistics."""
    if VERSION_RE.fullmatch(version) is None:
        raise ReleaseNotesError(f"invalid release version: {version!r}")
    if not changelogs:
        raise ReleaseNotesError("no tool changelog given")
    sections = {
        tool: extract_release_section(text, version, f"{tool} changelog") for tool, text in sorted(changelogs.items())
    }
    headings = {heading for heading, _ in sections.values()}
    if len(headings) != 1:
        raise ReleaseNotesError("the tool changelogs have different release dates or headings")
    cloc_body = cloc.strip()
    if not cloc_body:
        raise ReleaseNotesError("cloc output is empty")

    trivy_body = render_trivy_section(trivy_reports)
    tool_parts = "".join(f"### {tool.replace('-', ' ').title()}\n\n{body}\n\n" for tool, (_, body) in sections.items())
    return (
        f"{headings.pop()}\n\n"
        f"{tool_parts}"
        f"### Security Scan (Trivy)\n\n{trivy_body}\n\n"
        f"### Code Statistics (cloc)\n\n```\n{cloc_body}\n```\n"
    )


def parse_labeled_path(value: str) -> tuple[str, Path]:
    label, separator, path = value.partition("=")
    if not separator or not label or not path:
        raise argparse.ArgumentTypeError("expected LABEL=PATH")
    return label, Path(path)


parse_trivy_report = parse_labeled_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument(
        "--changelog",
        action="append",
        type=parse_labeled_path,
        required=True,
        metavar="TOOL=PATH",
        help="Changelog of one tool; repeat for every tool",
    )
    parser.add_argument("--cloc-file", type=Path, required=True)
    parser.add_argument(
        "--trivy-report",
        action="append",
        type=parse_trivy_report,
        required=True,
        metavar="LABEL=PATH",
        help="Trivy JSON report of one image; repeat for every scanned image",
    )
    parser.add_argument("--output", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    sys.stdout.reconfigure(line_buffering=True)
    summary = (__doc__ or "").strip().splitlines()
    print_header(SCRIPT, summary[0] if summary else "", __author__, HELP_URL)

    args = build_parser().parse_args(argv)
    try:
        notes = compose_release_notes(
            args.version,
            {tool: path.read_text(encoding="utf-8") for tool, path in args.changelog},
            args.cloc_file.read_text(encoding="utf-8"),
            args.trivy_report,
        )
        args.output.write_text(notes, encoding="utf-8")
    except (OSError, UnicodeError, ReleaseNotesError) as error:
        log("error", f"could not build release notes: {error}")
        return 1
    log("info", f"Wrote combined release notes for v{args.version}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
