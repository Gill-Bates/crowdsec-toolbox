#!/usr/bin/env python3
#
# crowdsec-metrics-exporter/tests/test_config.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Configuration parsing and validation without network access.
import os
import subprocess
import sys
from pathlib import Path

import pytest

from app import config


@pytest.mark.parametrize("raw", ["true", " TRUE ", "True"])
def test_env_bool_accepts_true_values(monkeypatch, raw):
    monkeypatch.setenv("EXPORTER_TEST_BOOL", raw)
    assert config._env_bool("EXPORTER_TEST_BOOL", False) is True


@pytest.mark.parametrize("raw", ["false", " FALSE ", "False"])
def test_env_bool_accepts_false_values(monkeypatch, raw):
    monkeypatch.setenv("EXPORTER_TEST_BOOL", raw)
    assert config._env_bool("EXPORTER_TEST_BOOL", True) is False


@pytest.mark.parametrize("raw", [None, "", "   "])
def test_env_bool_uses_default_when_unset_or_empty(monkeypatch, raw):
    if raw is None:
        monkeypatch.delenv("EXPORTER_TEST_BOOL", raising=False)
    else:
        monkeypatch.setenv("EXPORTER_TEST_BOOL", raw)
    assert config._env_bool("EXPORTER_TEST_BOOL", True) is True


@pytest.mark.parametrize("raw", ["treu", "yes", "0"])
def test_env_bool_rejects_ambiguous_values(monkeypatch, capsys, raw):
    monkeypatch.setenv("EXPORTER_TEST_BOOL", raw)
    with pytest.raises(SystemExit):
        config._env_bool("EXPORTER_TEST_BOOL", True)
    assert "Config Error: EXPORTER_TEST_BOOL" in capsys.readouterr().err


def test_questdb_event_table_must_differ_from_alert_table(capsys):
    with pytest.raises(SystemExit):
        config._validate_questdb_event_table("questdb", True, "crowdsec", "crowdsec")
    assert "EVENTS_TABLE must differ from QUESTDB_TABLE" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("backend", "enabled", "alert_table", "event_table"),
    [("questdb", False, "same", "same"), ("influxdb2", True, "same", "same"), ("questdb", True, "alerts", "events")],
)
def test_questdb_event_table_validation_allows_non_colliding_modes(backend, enabled, alert_table, event_table):
    config._validate_questdb_event_table(backend, enabled, alert_table, event_table)


def test_require_bare_host_accepts_hosts_and_ipv6_literals():
    assert config._require_bare_host("QUESTDB_URL", " db.example.org/ ") == "db.example.org"
    assert config._require_bare_host("QUESTDB_URL", "[::1]") == "[::1]"


@pytest.mark.parametrize("raw", ["db.example.org", "192.0.2.10", "[::1]", "[2001:db8::1]"])
def test_require_bare_host_accepts_dns_ipv4_and_ipv6(raw):
    assert config._require_bare_host("QUESTDB_URL", raw) == raw


@pytest.mark.parametrize(
    "raw",
    ["db.example.org?x=1", "db.example.org#frag", "user@db.example.org", "[::1", "[::1]:9000", "[nope]", "::1]"],
)
def test_require_bare_host_rejects_query_fragment_userinfo_and_bad_brackets(raw):
    with pytest.raises(SystemExit):
        config._require_bare_host("QUESTDB_URL", raw)


@pytest.mark.parametrize("raw", ["https://db.example.org", "db.example.org/path", "db.example.org:9000"])
def test_require_bare_host_rejects_scheme_path_and_port(raw):
    with pytest.raises(SystemExit):
        config._require_bare_host("QUESTDB_URL", raw)


@pytest.mark.parametrize("raw", ["/", "///", "  ", "bad host", "bad\nhost", "bad\x00host"])
def test_require_bare_host_rejects_empty_host_and_stray_characters(raw):
    with pytest.raises(SystemExit):
        config._require_bare_host("QUESTDB_URL", raw)


def test_host_with_a_port_points_to_the_url_form(capsys):
    with pytest.raises(SystemExit):
        config._require_bare_host("QUESTDB_URL", "db.example.org:9000")
    assert "use http(s)://host[:port] in QUESTDB_URL" in capsys.readouterr().err


_ENDPOINT_NAMES = "INFLUXDB_URL INFLUXDB_PORT INFLUXDB_USE_HTTPS QUESTDB_URL QUESTDB_PORT QUESTDB_USE_HTTPS"
_SETTING_PREFIXES = (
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


def _import_config(
    env=None, names="CROWDSEC_LAPI_CREDENTIALS_PATH QUESTDB_TABLE EVENTS_TABLE INFLUXDB_URL QUESTDB_URL"
):
    """Import app.config in a fresh process so import-time validation runs on `env` alone."""
    base = {k: v for k, v in os.environ.items() if not k.startswith(_SETTING_PREFIXES)}
    code = f"import app.config as c; print(*(getattr(c, n) for n in {names!r}.split()), sep='|')"
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=Path(__file__).resolve().parents[1],
        env={**base, **(env or {})},
        capture_output=True,
        text=True,
        check=False,
    )


def test_blank_path_and_table_settings_use_their_defaults():
    blank = {
        "INFLUXDB_TOKEN": "x",
        "CROWDSEC_LAPI_CREDENTIALS_PATH": "  ",
        "QUESTDB_TABLE": " ",
        "EVENTS_TABLE": "",
        "INFLUXDB_URL": "",
        "QUESTDB_URL": " ",
    }
    result = _import_config(blank)
    assert result.returncode == 0, result.stderr
    expected = "/etc/crowdsec/local_api_credentials.yaml|crowdsec|crowdsec_events|localhost|localhost"
    assert result.stdout.strip() == expected


def test_influxdb_backend_requires_a_token():
    result = _import_config()
    assert result.returncode != 0
    assert "INFLUXDB_TOKEN" in result.stderr
    assert _import_config({"METRICS_BACKEND": "questdb"}).returncode == 0


def test_config_error_and_log_lines_share_one_log_source(capsys):
    from app import logger

    assert config._exit("x").code == 1
    assert capsys.readouterr().err.split(" | ")[2] == logger.LOG_SOURCE == config.LOG_SOURCE
    assert logger.logger.name == logger.LOG_SOURCE


def test_config_error_cannot_forge_a_second_line(capsys):
    config._exit("bad\n2026-01-01 | INFO | fake | forged")
    assert len(capsys.readouterr().err.splitlines()) == 1


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({"INFLUXDB_URL": "https://iflx.example.com"}, "iflx.example.com|443|True|localhost|9000|False"),
        ({"INFLUXDB_URL": "http://iflx.example.com:8086"}, "iflx.example.com|8086|False|localhost|9000|False"),
        ({"QUESTDB_URL": "http://db:9000"}, "localhost|443|True|db|9000|False"),
        ({"QUESTDB_URL": "https://db.example.com"}, "localhost|443|True|db.example.com|443|True"),
        ({"INFLUXDB_URL": "http://[::1]:8086"}, "[::1]|8086|False|localhost|9000|False"),
        # A bare host keeps honoring the deprecated port and scheme settings.
        (
            {"INFLUXDB_URL": "iflx", "INFLUXDB_PORT": "8086", "INFLUXDB_USE_HTTPS": "false"},
            "iflx|8086|False|localhost|9000|False",
        ),
        # With a scheme in the URL the deprecated settings are ignored.
        (
            {"INFLUXDB_URL": "https://iflx", "INFLUXDB_PORT": "8086", "INFLUXDB_USE_HTTPS": "false"},
            "iflx|443|True|localhost|9000|False",
        ),
    ],
)
def test_endpoint_is_derived_from_the_url(env, expected):
    result = _import_config({"INFLUXDB_TOKEN": "x", **env}, names=_ENDPOINT_NAMES)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected


@pytest.mark.parametrize(
    "url",
    [
        "ftp://db",
        "https://db/path",
        "https://u:p@db",
        "https://db?x=1",
        "https://db:99999",
        "http://db:0",
        "https://db:0",
        "https://[::1",
        "http://[nope]:9000",
        "http://[1:2:3:4:5:6:7:8:9]:9000",
        "http://bad host:9000",
        "/",
        "///",
    ],
)
def test_url_with_unusable_parts_aborts(url):
    result = _import_config({"INFLUXDB_TOKEN": "x", "QUESTDB_URL": url}, names=_ENDPOINT_NAMES)
    assert result.returncode != 0
    assert "QUESTDB_URL" in result.stderr


@pytest.mark.parametrize("ttl", ["12h", "23h", "1h"])
def test_questdb_ttl_below_one_day_aborts_instead_of_lifting_retention(ttl):
    result = _import_config({"METRICS_BACKEND": "questdb", "QUESTDB_TTL": ttl}, names="QUESTDB_TTL_DAYS")
    assert result.returncode != 0
    assert "QUESTDB_TTL must be 0 or at least 1d" in result.stderr


@pytest.mark.parametrize("ttl", ["bogus", "12h"])
def test_invalid_questdb_ttl_is_ignored_for_influxdb_backend(ttl):
    result = _import_config(
        {"METRICS_BACKEND": "influxdb2", "INFLUXDB_TOKEN": "x", "QUESTDB_TTL": ttl},
        names="QUESTDB_TTL QUESTDB_TTL_DAYS",
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "None|None"


def test_bogus_questdb_ttl_aborts_for_questdb_backend():
    result = _import_config({"METRICS_BACKEND": "questdb", "QUESTDB_TTL": "bogus"}, names="QUESTDB_TTL_DAYS")
    assert result.returncode != 0
    assert "QUESTDB_TTL" in result.stderr


@pytest.mark.parametrize(("ttl", "days"), [("0", "None"), ("0d", "None"), ("24h", "1"), ("365d", "365")])
def test_questdb_ttl_of_zero_or_whole_days_is_accepted(ttl, days):
    result = _import_config({"METRICS_BACKEND": "questdb", "QUESTDB_TTL": ttl}, names="QUESTDB_TTL_DAYS")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == days


@pytest.mark.parametrize("name", ["INFLUXDB_TOKEN", "QUESTDB_TOKEN", "QUESTDB_USERNAME", "QUESTDB_PASSWORD"])
def test_credentials_with_control_characters_abort_at_startup(name):
    result = _import_config({"INFLUXDB_TOKEN": "x", name: "se\ncret"}, names="INFLUXDB_URL")
    assert result.returncode != 0
    assert f"{name} contains invalid control characters" in result.stderr


@pytest.mark.parametrize(
    ("value", "expected"), [("true", "True"), ("True", "False"), (" true", "False"), ("yes", "False")]
)
def test_run_once_matches_the_entrypoint_exactly(value, expected):
    result = _import_config({"INFLUXDB_TOKEN": "x", "RUN_ONCE": value}, names="RUN_ONCE")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected


def test_removed_settings_are_named_once_each():
    from app import settings_compat

    environ = {
        "REQUEST_TIMEOUT": "30",
        "EVENTS_SINCE": "2h",
        "INFLUXDB_PORT": "8086",
        "RUN_EVERY_HOUR": "6",
        "LOG_LEVEL": "INFO",
    }
    messages = settings_compat.removed_setting_messages(environ)
    assert [m.split(" ")[0] for m in messages] == ["REQUEST_TIMEOUT", "EVENTS_SINCE", "INFLUXDB_PORT", "RUN_EVERY_HOUR"]
    assert settings_compat.removed_setting_messages({"REQUEST_TIMEOUT": "  ", "LOG_LEVEL": "INFO"}) == []


def test_setting_check_module_warns_on_stderr_in_the_log_layout():
    result = subprocess.run(
        [sys.executable, "-m", "app.settings_compat"],
        cwd=Path(__file__).resolve().parents[1],
        env={"PATH": os.environ["PATH"], "CROWDSEC_ALERT_LIMIT": "500"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert result.stdout == ""
    assert " | WARNING  | crowdsec_metrics | CROWDSEC_ALERT_LIMIT is no longer read" in result.stderr


@pytest.mark.parametrize(
    ("env", "names", "expected"),
    [
        ({"LOG_LEVEL": " ", "METRICS_BACKEND": ""}, "LOG_LEVEL METRICS_BACKEND", "INFO|influxdb2"),
        (
            {"INFLUXDB_ORGANIZATION": "", "INFLUXDB_BUCKET": " "},
            "INFLUXDB_ORGANIZATION INFLUXDB_BUCKET",
            "myOrg|crowdsec",
        ),
        ({"METRICS_BACKEND": "questdb", "QUESTDB_TTL": ""}, "QUESTDB_TTL_DAYS", "365"),
    ],
)
def test_empty_settings_use_their_defaults(env, names, expected):
    result = _import_config({"INFLUXDB_TOKEN": "x", **env}, names=names)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected


@pytest.mark.parametrize(("value", "expected"), [(None, "dev"), ("", "dev"), ("abc1234", "abc1234")])
def test_git_sha_falls_back_to_dev_for_an_empty_build_arg(value, expected):
    env = {k: v for k, v in os.environ.items() if k != "GIT_SHA"}
    if value is not None:
        env["GIT_SHA"] = value
    code = "from app.version import GIT_SHA; print(GIT_SHA)"
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=Path(__file__).resolve().parents[1],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected
