#!/usr/bin/env python3
#
# crowdsec-metrics-exporter/app/settings_compat.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""
Warns once about removed or deprecated settings.

Run as `python -m app.settings_compat` by the container entrypoint, which then sets
`SETTINGS_CHECKED` so the per-run `main.py` stays quiet. It never imports `app.config`.
"""

import os
import sys
from collections.abc import Mapping

from .boot_log import LOG

CHECKED_MARKER = "SETTINGS_CHECKED"

# Names whose value is derived at runtime; the value is not read.
DERIVED = (
    "CROWDSEC_LAPI_TIMEOUT",
    "CROWDSEC_ALERT_LIMIT",
    "REQUEST_TIMEOUT",
    "EVENTS_SINCE",
)
# Names still honored for an existing deployment, but only when the matching URL has no scheme.
URL_FALLBACK = (
    "INFLUXDB_PORT",
    "INFLUXDB_USE_HTTPS",
    "QUESTDB_PORT",
    "QUESTDB_USE_HTTPS",
)
# Honored as an alias of RUN_INTERVAL.
ALIASES = {"RUN_EVERY_HOUR": "RUN_INTERVAL (seconds)"}


def removed_setting_messages(environ: Mapping[str, str]) -> list[str]:
    """Return one warning per set variable that is removed or deprecated (the deprecated ones are still honored)."""
    messages = [
        f"{name} is no longer read; its value is now derived at runtime. Remove it from your settings"
        for name in DERIVED
        if environ.get(name, "").strip()
    ]
    messages += [
        f"{name} is deprecated; put the port and scheme into the URL, e.g. https://host:8086. "
        "It is only honored while the URL has no scheme"
        for name in URL_FALLBACK
        if environ.get(name, "").strip()
    ]
    messages += [
        f"{name} is deprecated and still honored; use {replacement} instead"
        for name, replacement in ALIASES.items()
        if environ.get(name, "").strip()
    ]
    return messages


def main() -> int:
    for message in removed_setting_messages(os.environ):
        LOG.print_log("WARNING", "WARNING", message)
    return 0


if __name__ == "__main__":
    sys.exit(main())
