#!/usr/bin/env python3
#
# crowdsec-abuse-reporter/tests/test_banner.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import gillbates_github_release_checker as release_checker

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.banner import print_banner


def _status(state):
    return release_checker.ReleaseStatus(state, "Gill-Bates/crowdsec-toolbox", "1.9.0", "2.0.0")


class BannerTest(unittest.TestCase):
    def test_print_banner_centers_logo_and_metadata_on_one_canvas(self):
        buffer = io.StringIO()

        with (
            patch.object(release_checker, "release_status", return_value=_status(release_checker.ReleaseState.CURRENT)),
            redirect_stdout(buffer),
        ):
            print_banner("1.2.3", "abcdef1234567890")

        self.assertTrue(buffer.getvalue().endswith("\n\n"))
        lines = [line for line in buffer.getvalue().splitlines() if line.strip()]
        title_line = next(line for line in lines if "crowdsec-abuse-reporter" in line)
        version_line = next(line for line in lines if "| by Gill-Bates" in line)
        banner_lines = lines[: lines.index(title_line)]
        canvas_width = max(map(len, [*banner_lines, title_line, version_line]))

        self.assertEqual(len(title_line), canvas_width)
        self.assertTrue(all(len(line) == canvas_width for line in banner_lines))
        self.assertEqual(title_line, ">>> crowdsec-abuse-reporter | Automated Abuse Reporting <<<".center(canvas_width))
        self.assertEqual(version_line, "v1.2.3 (abcdef1) | by Gill-Bates".center(canvas_width))

    def test_release_notice_of_this_repository_follows_the_banner(self):
        buffer = io.StringIO()
        newer = _status(release_checker.ReleaseState.NEWER)
        with patch.object(release_checker, "release_status", return_value=newer) as lookup, redirect_stdout(buffer):
            print_banner("1.9.0", "abcdef1234567890")
        head, _, tail = buffer.getvalue().partition("\n\nA new version is available: v2.0.0")
        self.assertTrue(head.rstrip().endswith("| by Gill-Bates"))
        self.assertTrue(tail.endswith("\n\n"))
        lookup.assert_called_once_with("1.9.0", "Gill-Bates/crowdsec-toolbox")

    def test_release_verdict_is_cached_across_starts(self):
        current = _status(release_checker.ReleaseState.CURRENT)
        with (
            tempfile.TemporaryDirectory() as state_dir,
            patch.object(release_checker, "release_status", return_value=current) as lookup,
            redirect_stdout(io.StringIO()),
        ):
            cache = Path(state_dir) / "release_check.json"
            print_banner("1.9.0", cache_path=cache)
            print_banner("1.9.0", cache_path=cache)
            self.assertTrue(cache.is_file())
        lookup.assert_called_once()


if __name__ == "__main__":
    unittest.main()
