#!/usr/bin/env python3
#
# crowdsec-metrics-exporter/tests/test_crowdsec.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# LAPI fetch completeness (limit escalation, ceiling) and incomplete event details, over mocked HTTP.
import io

import gillbates_github_release_checker
import httpx2
import pytest
from gillbates_crowdsec_lapi_client import LapiClient, LapiCredentials

import main
from app import banner, crowdsec
from app.version import GIT_SHA, VERSION

BASE = "http://lapi.test/v1"


def _client(handler) -> LapiClient:
    def with_login(request):
        if request.url.path.endswith("/watchers/login"):
            return httpx2.Response(200, json={"token": "tok"})
        return handler(request)

    return LapiClient(
        LapiCredentials(BASE, "machine", "secret"),
        transport=httpx2.MockTransport(with_login),
        sleep=lambda _seconds: None,
    )


def _patch_lapi(monkeypatch, handler, limit=2, ceiling=100):
    monkeypatch.setattr(crowdsec, "_build_lapi_client", lambda _timeout: _client(handler))
    monkeypatch.setattr(crowdsec, "START_ALERT_LIMIT", limit)
    monkeypatch.setattr(crowdsec, "MAX_ALERT_FETCH_LIMIT", ceiling)


def test_full_response_escalates_limit_until_shorter_than_limit(monkeypatch):
    limits = []

    def handler(request):
        limit = int(request.url.params["limit"])
        limits.append(limit)
        return httpx2.Response(200, json=[{"id": i} for i in range(min(limit, 25))])

    _patch_lapi(monkeypatch, handler, limit=2, ceiling=1000)
    assert len(crowdsec.get_crowdsec_decisions()) == 25
    assert limits == [2, 20, 200]


def test_transient_retry_emits_one_formatted_warning(monkeypatch, capsys):
    attempts = 0

    def handler(_request):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx2.Response(503, text="temporary")
        return httpx2.Response(200, json=[])

    _patch_lapi(monkeypatch, handler, limit=2, ceiling=20)
    assert crowdsec.get_crowdsec_decisions() == []
    warnings = [line for line in capsys.readouterr().err.splitlines() if "LAPI request GET /alerts failed" in line]
    assert len(warnings) == 1
    assert " | WARNING  | " in warnings[0]
    assert "503 Service Unavailable" in warnings[0]


def _saturated_handler(limits):
    def handler(request):
        if not request.url.path.endswith("/alerts"):
            return httpx2.Response(200, json={"id": 1, "events": [{"meta": []}]})
        limit = int(request.url.params["limit"])
        limits.append(limit)
        return httpx2.Response(200, json=[{"id": i, "events": [{}]} for i in range(limit)])

    return handler


def test_saturated_ceiling_raises_incomplete_with_fetched_alerts(monkeypatch, capsys):
    limits = []
    _patch_lapi(monkeypatch, _saturated_handler(limits), limit=2, ceiling=20)
    with pytest.raises(crowdsec.CrowdSecIncompleteFetchError) as excinfo:
        crowdsec.get_crowdsec_decisions()
    assert len(excinfo.value.alerts) == 20
    assert limits == [2, 20]
    warnings = [line for line in capsys.readouterr().err.splitlines() if "maximum fetch limit" in line]
    assert len(warnings) == 1
    assert " | WARNING  | " in warnings[0]


def test_saturated_ceiling_event_fetch_still_returns_alerts_in_error(monkeypatch):
    _patch_lapi(monkeypatch, _saturated_handler([]), limit=2, ceiling=20)
    with pytest.raises(crowdsec.CrowdSecIncompleteFetchError) as excinfo:
        crowdsec.get_crowdsec_alerts("30m")
    assert len(excinfo.value.alerts) == 20


@pytest.fixture
def main_env(monkeypatch, isolated_main, sent_payloads):
    """Return a configurator that sets what the LAPI fetch yields; sent payloads land in the returned list."""

    def configure(*, decisions=None, error=None, events=False):
        def fake_decisions():
            if error is not None:
                raise error
            return decisions

        monkeypatch.setattr(isolated_main, "METRICS_BACKEND", "questdb")
        monkeypatch.setattr(isolated_main, "ensure_questdb_version", lambda: True)
        monkeypatch.setattr(isolated_main, "get_crowdsec_decisions", fake_decisions)
        monkeypatch.setattr(isolated_main, "EVENTS_ENABLED", events)
        return sent_payloads

    return configure


_DECISION = {"id": 1, "source": {"ip": "203.0.113.7"}, "start_at": "2026-01-02T03:04:05Z"}


def test_main_exports_partial_alerts_but_exits_1_at_ceiling(main_env):
    error = crowdsec.CrowdSecIncompleteFetchError("ceiling", [_DECISION])
    sent = main_env(error=error)
    assert main.main() == 1
    assert len(sent) == 1


def test_main_complete_run_exits_0(main_env):
    sent = main_env(decisions=[_DECISION])
    assert main.main() == 0
    assert len(sent) == 1


def test_main_banner_centers_metadata_and_separates_logs(main_env, capsys):
    main_env(decisions=[])
    assert main.main() == 0

    lines = capsys.readouterr().out.splitlines()
    title_index = next(i for i, line in enumerate(lines) if "crowdsec-metrics-exporter" in line)
    banner_block = lines[: title_index + 3]
    canvas_width = max(map(len, banner_block))
    assert len(lines[title_index]) == canvas_width
    assert all(len(line) == canvas_width for line in lines[:title_index])
    assert lines[title_index] == ">>> crowdsec-metrics-exporter | Metrics Export Tool for CrowdSec <<<".center(
        canvas_width
    )
    assert lines[title_index + 1] == f"v{VERSION} ({GIT_SHA[:7]}) | by Gill-Bates".center(canvas_width)
    assert lines[title_index + 2] == "Independent project; not affiliated with CrowdSec".center(canvas_width)
    assert lines[title_index + 3] == ""
    assert " | INFO     | crowdsec_metrics | Starting CrowdSec" in lines[title_index + 4]


def test_banner_uses_colors_only_for_tty_and_prints_build_metadata(monkeypatch):
    class Stream(io.StringIO):
        def __init__(self, tty):
            super().__init__()
            self.tty = tty

        def isatty(self):
            return self.tty

    tty = Stream(True)
    monkeypatch.setattr("sys.stdout", tty)
    banner.print_banner("1.2.3", "abcdef012345")
    colored = tty.getvalue()
    assert "\033[96m\033[1m" in colored
    assert "\033[97m" in colored
    assert "\033[90m" in colored
    assert ">>> crowdsec-metrics-exporter | Metrics Export Tool for CrowdSec <<<" in colored
    assert "v1.2.3 (abcdef0) | by Gill-Bates" in colored

    plain = Stream(False)
    monkeypatch.setattr("sys.stdout", plain)
    banner.print_banner("1.2.3", "abcdef012345")
    output = plain.getvalue()
    assert "\033[" not in output
    assert ">>> crowdsec-metrics-exporter | Metrics Export Tool for CrowdSec <<<" in output
    assert "v1.2.3 (abcdef0) | by Gill-Bates" in output


def test_banner_prints_the_release_notice_of_this_repository_after_the_banner(monkeypatch, capsys):
    calls = []

    def status(running, repo):
        calls.append((running, repo))
        return gillbates_github_release_checker.ReleaseStatus(
            gillbates_github_release_checker.ReleaseState.NEWER, repo, running, "2.0.0"
        )

    monkeypatch.setattr(gillbates_github_release_checker, "release_status", status)
    banner.print_banner("1.9.0", "abcdef012345")
    out = capsys.readouterr().out
    head, _, tail = out.partition("\n\nA new version is available: v2.0.0")
    assert head.rstrip().endswith("not affiliated with CrowdSec")
    assert tail.endswith("\n\n")
    assert calls == [("1.9.0", "Gill-Bates/crowdsec-toolbox")]


def test_event_ceiling_exports_partial_events_and_main_exits_1(monkeypatch, main_env):
    sent = main_env(decisions=[_DECISION], events=True)
    partial = [{"id": 1, "start_at": "2026-01-02T03:04:05Z", "events": [{"meta": []}]}]

    def fake_fetch(_since):
        raise crowdsec.CrowdSecIncompleteFetchError("ceiling", partial)

    monkeypatch.setattr(main, "get_crowdsec_alerts", fake_fetch)
    assert main.main() == 1
    assert len(sent) == 2


def _detail_handler(failing_ids):
    def handler(request):
        if request.url.path.endswith("/alerts"):
            return httpx2.Response(200, json=[{"id": 1}, {"id": 2}])
        alert_id = int(request.url.path.rsplit("/", 1)[1])
        if alert_id in failing_ids:
            return httpx2.Response(404)
        return httpx2.Response(200, json={"id": alert_id, "events": [{"meta": []}]})

    return handler


def test_failed_event_detail_raises_incomplete_with_all_alerts(monkeypatch, capsys):
    _patch_lapi(monkeypatch, _detail_handler({2}), limit=100)
    with pytest.raises(crowdsec.CrowdSecIncompleteFetchError) as excinfo:
        crowdsec.get_crowdsec_alerts("30m")
    assert [alert["id"] for alert in excinfo.value.alerts] == [1, 2]
    assert excinfo.value.alerts[0]["events"]
    assert "events" not in excinfo.value.alerts[1]
    warnings = [line for line in capsys.readouterr().err.splitlines() if "Failed to fetch detail for alert 2" in line]
    assert len(warnings) == 1
    assert " | WARNING  | " in warnings[0]


def test_complete_event_details_return_normally(monkeypatch):
    _patch_lapi(monkeypatch, _detail_handler(set()), limit=100)
    alerts = crowdsec.get_crowdsec_alerts("30m")
    assert [alert["id"] for alert in alerts] == [1, 2]
    assert all(alert["events"] for alert in alerts)


@pytest.mark.parametrize(
    "detail",
    [
        {"id": 1, "events_count": 2},
        {"id": 1, "events_count": 2, "events": []},
        {"id": 1, "events_count": 2, "events": [{}, "malformed"]},
    ],
    ids=["missing-events", "empty-event-list", "malformed-event"],
)
def test_successful_but_incomplete_event_detail_fails_the_fetch(monkeypatch, detail):
    summary = {"id": 1, "events_count": 2}

    def handler(request):
        if request.url.path.endswith("/alerts"):
            return httpx2.Response(200, json=[summary])
        return httpx2.Response(200, json=detail)

    _patch_lapi(monkeypatch, handler, limit=100)
    with pytest.raises(crowdsec.CrowdSecIncompleteFetchError) as excinfo:
        crowdsec.get_crowdsec_alerts("30m")
    assert excinfo.value.alerts == [summary]
    assert "Event detail missing" in str(excinfo.value)


def test_capped_event_list_is_complete(monkeypatch):
    # CrowdSec stores fewer events than events_count (scenario cache_size).
    detail = {"id": 1, "events_count": 50, "events": [{"meta": []}] * 6}

    def handler(request):
        if request.url.path.endswith("/alerts"):
            return httpx2.Response(200, json=[{"id": 1, "events_count": 50}])
        return httpx2.Response(200, json=detail)

    _patch_lapi(monkeypatch, handler, limit=100)
    assert crowdsec.get_crowdsec_alerts("30m") == [detail]


def test_incomplete_events_are_still_written_but_run_fails(monkeypatch, sent_payloads):
    partial = [{"id": 1, "events": []}]

    def fake_fetch(_since):
        raise crowdsec.CrowdSecIncompleteFetchError("missing", partial)

    monkeypatch.setattr(main, "get_crowdsec_alerts", fake_fetch)
    monkeypatch.setattr(main, "build_event_lines", lambda *_a, **_k: (["line"], 0))
    assert main.export_events("host") is False
    assert sent_payloads == ["line"]


def test_lapi_client_binds_settings_over_the_credentials_file(monkeypatch, tmp_path):
    path = tmp_path / "local_api_credentials.yaml"
    path.write_text("url: http://file:8080\nlogin: file-machine\npassword: file-secret\n", encoding="utf-8")
    monkeypatch.setattr(crowdsec, "CROWDSEC_LAPI_CREDENTIALS_PATH", str(path))
    monkeypatch.setattr(crowdsec, "CROWDSEC_LAPI_URL", "http://env:8080")
    monkeypatch.setattr(crowdsec, "CROWDSEC_LAPI_MACHINE_ID", "")
    monkeypatch.setattr(crowdsec, "CROWDSEC_LAPI_PASSWORD", "")
    with crowdsec._build_lapi_client(10.0) as client:
        credentials = client._credentials
        assert (credentials.url, credentials.machine_id, credentials.password) == (
            "http://env:8080",
            "file-machine",
            "file-secret",
        )


def test_missing_credentials_fail_with_the_operator_hint(monkeypatch, tmp_path):
    for name in ("CROWDSEC_LAPI_URL", "CROWDSEC_LAPI_MACHINE_ID", "CROWDSEC_LAPI_PASSWORD"):
        monkeypatch.setattr(crowdsec, name, "")
    monkeypatch.setattr(crowdsec, "CROWDSEC_LAPI_CREDENTIALS_PATH", str(tmp_path / "absent.yaml"))
    with pytest.raises(crowdsec.CrowdSecFetchError) as excinfo, crowdsec._build_lapi_client(10.0) as client:
        client.login()
    assert "CROWDSEC_LAPI_MACHINE_ID" in excinfo.value.hint


def test_hostname_override_wins_and_is_stripped(monkeypatch):
    monkeypatch.setattr(crowdsec, "HOSTNAME_OVERRIDE", "  edge-1 ")
    assert crowdsec.get_hostname() == "edge-1"


@pytest.mark.parametrize("override", ["a\nb", "a\rb", "a\x00b"])
def test_hostname_override_with_control_characters_is_rejected(monkeypatch, override):
    monkeypatch.setattr(crowdsec, "HOSTNAME_OVERRIDE", override)
    with pytest.raises(ValueError, match="HOSTNAME_OVERRIDE"):
        crowdsec.get_hostname()
