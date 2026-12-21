#!/usr/bin/env python3
#
# crowdsec-metrics-exporter/app/version.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Application version and build revision."""

import os
from pathlib import Path

from gillbates_github_release_checker import project_version

_PYPROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"
VERSION = os.environ.get("APP_VERSION") or project_version(_PYPROJECT) or "dev"
GIT_SHA = os.environ.get("GIT_SHA") or "dev"
