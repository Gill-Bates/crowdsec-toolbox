#!/usr/bin/env python3
#
# crowdsec-metrics-exporter/app/banner.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Startup banner: this tool supplies the logo and title; gillbates-logging does the rest."""

from pathlib import Path

import gillbates_logging

from .version import GIT_SHA as _DEFAULT_GIT_SHA
from .version import VERSION as _DEFAULT_VERSION

TITLE = ">>> crowdsec-metrics-exporter | Metrics Export Tool for CrowdSec <<<"
RELEASE_REPO = "Gill-Bates/crowdsec-toolbox"

_LOGO = r"""
    ______                       _______
   / ____/________ _      ______/ / ___/___  _____
  / /   / ___/ __ \ | /| / / __  /\__ \/ _ \/ ___/
 / /___/ /  / /_/ / |/ |/ / /_/ /___/ /  __/ /__
 \____/_/   \____/|__/|__/\__,_//____/\___/\___/
"""


def print_banner(version: str | None = None, git_sha: str | None = None, cache_path: Path | None = None) -> None:
    """Print the startup banner with this tool's logo and title."""
    gillbates_logging.print_app_banner(
        _LOGO,
        TITLE,
        version=_DEFAULT_VERSION if version is None else version,
        git_sha=_DEFAULT_GIT_SHA if git_sha is None else git_sha,
        release_repo=RELEASE_REPO,
        cache_path=cache_path,
    )
