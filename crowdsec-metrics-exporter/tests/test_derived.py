#!/usr/bin/env python3
#
# crowdsec-metrics-exporter/tests/test_derived.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Invariants of the values that replace former settings: bounds and the direction they adapt in.
import httpx2
import pytest
from gillbates_crowdsec_lapi_client import (
    CrowdSecFetchError,
    CrowdSecIncompleteFetchError,
    EnrichedAlerts,
    LapiClient,
    LapiCredentials,
)

from app import crowdsec, derived

INTERVALS = [1, 9, 60, 600, 3600, 21600, 86400, 604800, 31536000]


@pytest.mark.parametrize("interval", INTERVALS)
def test_timeout_ladder_grows_and_ends_at_the_schedule_cap(interval):
    ladder = derived.lapi_timeouts(interval)
    assert list(ladder) == sorted(set(ladder))
    assert ladder[-1] == derived.timeout_cap_seconds(interval)
    assert 30 <= ladder[-1] <= 300
    assert ladder[0] <= ladder[-1]
    # Doubling keeps the worst case of one operation near twice the cap, as the docstrings state.
    assert sum(ladder) <= 2 * ladder[-1] + ladder[0]


@pytest.mark.parametrize("interval", INTERVALS)
def test_write_timeout_grows_with_the_payload_within_the_cap(interval):
    sizes = [0, 1024, 10**6, 10**8, 10**12]
    timeouts = [derived.write_timeout_seconds(size, interval) for size in sizes]
    assert timeouts == sorted(timeouts)
    assert timeouts[0] >= 10
    assert timeouts[-1] == derived.timeout_cap_seconds(interval)


@pytest.mark.parametrize("one_shot", [False, True])
def test_events_window_covers_the_gap_between_runs_and_grows_with_the_interval(one_shot):
    seconds = []
    for interval in INTERVALS:
        window = derived.events_window(interval, one_shot=one_shot, ttl_days=None)
        value = int(window[:-1]) * {"m": 60, "h": 3600, "d": 86400}[window[-1]]
        seconds.append(value)
        if interval <= 86400:
            assert value >= interval + derived.max_jitter_seconds(interval)
    assert seconds == sorted(seconds)


def test_events_window_is_capped_by_retention_but_not_below_its_floor():
    assert derived.events_window(86400, one_shot=False, ttl_days=1) == "1d"
    assert derived.events_window(60, one_shot=False, ttl_days=1) == "10m"
    assert derived.events_window(60, one_shot=True, ttl_days=None) == "1h"


@pytest.mark.parametrize(
    ("seconds", "expected"), [(600, "10m"), (601, "11m"), (3600, "1h"), (5400, "90m"), (86400, "1d"), (90000, "25h")]
)
def test_lapi_duration_rounds_up_to_whole_minutes(seconds, expected):
    assert derived.format_lapi_duration(seconds) == expected


@pytest.mark.parametrize(
    ("environ", "expected"),
    [
        ({}, 60),
        ({"RUN_INTERVAL": "300"}, 300),
        ({"RUN_EVERY_HOUR": "6", "RUN_INTERVAL": "5"}, 21600),
        ({"RUN_INTERVAL": "x"}, 60),
        ({"RUN_INTERVAL": "0"}, 60),
    ],
)
def test_schedule_interval_follows_the_entrypoint_precedence(environ, expected):
    assert derived.schedule_interval_seconds(environ) == expected


def test_a_timed_out_fetch_is_retried_with_the_next_timeout(monkeypatch):
    seen = []

    def handler_for(timeout):
        def handler(_request):
            if timeout < 20:
                raise httpx2.ReadTimeout("slow")
            return httpx2.Response(200, json=[{"id": 1}])

        return handler

    def build(timeout):
        seen.append(timeout)
        return LapiClient(
            LapiCredentials("http://lapi:8080", "m", "p"),
            transport=httpx2.MockTransport(
                lambda r: (
                    httpx2.Response(200, json={"token": "t"})
                    if r.url.path.endswith("login")
                    else handler_for(timeout)(r)
                )
            ),
            max_attempts=1,
            sleep=lambda _s: None,
        )

    monkeypatch.setattr(crowdsec, "_build_lapi_client", build)
    monkeypatch.setattr(crowdsec, "CROWDSEC_LAPI_TIMEOUTS", (10.0, 20.0, 30.0))
    assert crowdsec.get_crowdsec_decisions() == [{"id": 1}]
    assert seen == [10.0, 20.0]


def test_a_failure_other_than_a_timeout_is_not_retried(monkeypatch):
    seen = []

    def build(timeout):
        seen.append(timeout)
        return LapiClient(
            LapiCredentials("http://lapi:8080", "m", "p"),
            transport=httpx2.MockTransport(lambda _r: httpx2.Response(401)),
            max_attempts=1,
            sleep=lambda _s: None,
        )

    monkeypatch.setattr(crowdsec, "_build_lapi_client", build)
    monkeypatch.setattr(crowdsec, "CROWDSEC_LAPI_TIMEOUTS", (10.0, 20.0))
    with pytest.raises(crowdsec.CrowdSecFetchError):
        crowdsec.get_crowdsec_decisions()
    assert seen == [10.0]


def test_problems_of_a_timed_out_attempt_do_not_survive_the_retry(monkeypatch):
    class Attempt:
        def __init__(self, timeout):
            self.timeout = timeout

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

        def fetch_alerts(self, _params, **_kwargs):
            if self.timeout < 20:
                raise CrowdSecIncompleteFetchError("ceiling reached", [{"id": 1}])
            return [{"id": 1}]

        def fetch_alert_details(self, alerts):
            if self.timeout < 20:
                raise CrowdSecFetchError("login failed") from httpx2.ReadTimeout("slow")
            return EnrichedAlerts(alerts=alerts, fetched=0, failed=0, skipped=0)

    monkeypatch.setattr(crowdsec, "_build_lapi_client", Attempt)
    monkeypatch.setattr(crowdsec, "CROWDSEC_LAPI_TIMEOUTS", (10.0, 20.0))
    assert crowdsec.get_crowdsec_alerts("1h") == [{"id": 1}]
