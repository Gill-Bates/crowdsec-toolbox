#!/usr/bin/env python3
#
# crowdsec-metrics-exporter/tests/conftest.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# app.config reads the environment at import time and exits on invalid values,
# so drop every exporter setting before the first import and test against defaults.
import os

import pytest

_PREFIXES = (
    "LOG_LEVEL",
    "METRICS_BACKEND",
    "CROWDSEC_",
    "INFLUXDB_",
    "QUESTDB_",
    "EVENTS_",
    "RUN_",
    "REQUEST_",
    "GIT_SHA",
    "HOSTNAME_OVERRIDE",
)

for _key in [key for key in os.environ if key.startswith(_PREFIXES)]:
    del os.environ[_key]
# influxdb2 is the default backend and requires a token at import time.
os.environ.update({"INFLUXDB_TOKEN": "test-value"})


@pytest.fixture
def isolated_main(monkeypatch):
    """Return `main` with its process wiring stubbed; the test supplies the data sources."""
    import main

    monkeypatch.setattr(main, "exit_on_signal", lambda *_args, **_kwargs: lambda: None)
    monkeypatch.setattr(main, "get_hostname", lambda: "host")
    monkeypatch.setattr(main, "EVENTS_ENABLED", False)
    return main


@pytest.fixture
def sent_payloads(monkeypatch):
    """Collect every payload handed to `main._send`; each send reports OK."""
    import main

    sent = []
    monkeypatch.setattr(main, "_send", lambda payload, *_a: sent.append(payload) or main.SendStatus.OK)
    return sent


@pytest.fixture(autouse=True)
def no_release_lookup(monkeypatch):
    """Keep the startup banner offline; tests of the lookup itself patch it again."""
    import gillbates_github_release_checker

    monkeypatch.setattr(
        gillbates_github_release_checker,
        "release_status",
        lambda running, repo: gillbates_github_release_checker.ReleaseStatus(
            gillbates_github_release_checker.ReleaseState.FAILED, repo, running
        ),
    )
