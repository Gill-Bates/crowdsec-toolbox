#!/usr/bin/env python3
#
# crowdsec-metrics-exporter/tests/test_config.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

# Pure parsing and validation helpers of app.config; no network, no settings.env.
import os
import subprocess
import sys
from pathlib import Path

import pytest

from app import config


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("KEY=value", ("KEY", "value")),
        ("export KEY=value", ("KEY", "value")),
        ('KEY="quoted value"', ("KEY", "quoted value")),
        ("KEY='single'", ("KEY", "single")),
        ("KEY=value # inline comment", ("KEY", "value")),
        ("KEY=pass#word", ("KEY", "pass#word")),
        ("KEY=a=b", ("KEY", "a=b")),
        ('KEY="value" # comment', ("KEY", "value")),
        ("KEY='value'   # comment", ("KEY", "value")),
        ('KEY="a # b" # comment', ("KEY", "a # b")),
        ('KEY="a#b"', ("KEY", "a#b")),
        ('KEY=""', ("KEY", "")),
        ('KEY="" # empty', ("KEY", "")),
        ('KEY="unterminated', ("KEY", '"unterminated')),
    ],
)
def test_parse_env_line_accepts_dotenv_forms(line, expected):
    assert config._parse_env_line(line) == expected


@pytest.mark.parametrize("line", ["", "   ", "# comment", "no equals sign", "1BAD=x", "=value", "BAD KEY=x"])
def test_parse_env_line_ignores_non_assignments(line):
    assert config._parse_env_line(line) is None


def test_load_settings_env_override_controls_precedence(tmp_path, monkeypatch):
    env_file = tmp_path / "settings.env"
    env_file.write_text("EXPORTER_TEST_KEY=from-file\n", encoding="utf-8")
    monkeypatch.setenv("EXPORTER_TEST_KEY", "ambient")

    config.load_settings_env(env_file, override=False)
    assert config.os.environ["EXPORTER_TEST_KEY"] == "ambient"

    config.load_settings_env(env_file, override=True)
    assert config.os.environ["EXPORTER_TEST_KEY"] == "from-file"


def test_load_settings_env_missing_file_is_not_an_error(tmp_path):
    config.load_settings_env(tmp_path / "absent.env", override=True)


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


def _import_config(env=None):
    """Import app.config in a fresh process so import-time validation runs on `env` alone."""
    base = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("CROWDSEC_", "INFLUXDB_", "QUESTDB_", "EVENTS_", "RUN_", "REQUEST_"))
    }
    base.pop("METRICS_BACKEND", None)
    names = "CROWDSEC_LAPI_CREDENTIALS_PATH QUESTDB_TABLE EVENTS_TABLE INFLUXDB_URL QUESTDB_URL"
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


def _endpoint(env, names="INFLUXDB_URL INFLUXDB_PORT INFLUXDB_USE_HTTPS QUESTDB_URL QUESTDB_PORT QUESTDB_USE_HTTPS"):
    code = f"import app.config as c; print(*(getattr(c, n) for n in {names!r}.split()), sep='|')"
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=Path(__file__).resolve().parents[1],
        env={**{k: v for k, v in os.environ.items() if not k.startswith(("INFLUXDB_", "QUESTDB_"))}, **env},
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({"INFLUXDB_URL": "https://iflx.example.com"}, "iflx.example.com|443|True|localhost|9000|False"),
        ({"INFLUXDB_URL": "http://iflx.example.com:8086"}, "iflx.example.com|8086|False|localhost|9000|False"),
        ({"QUESTDB_URL": "http://db:9000"}, "localhost|443|True|db|9000|False"),
        ({"QUESTDB_URL": "https://db.example.com"}, "localhost|443|True|db.example.com|443|True"),
        ({"INFLUXDB_URL": "http://[::1]:8086"}, "[::1]|8086|False|localhost|9000|False"),
        # A bare host keeps honoring the removed port and scheme settings.
        (
            {"INFLUXDB_URL": "iflx", "INFLUXDB_PORT": "8086", "INFLUXDB_USE_HTTPS": "false"},
            "iflx|8086|False|localhost|9000|False",
        ),
        # With a scheme in the URL the removed settings are ignored.
        (
            {"INFLUXDB_URL": "https://iflx", "INFLUXDB_PORT": "8086", "INFLUXDB_USE_HTTPS": "false"},
            "iflx|443|True|localhost|9000|False",
        ),
    ],
)
def test_endpoint_is_derived_from_the_url(env, expected):
    result = _endpoint({"INFLUXDB_TOKEN": "x", **env})
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected


@pytest.mark.parametrize("url", ["ftp://db", "https://db/path", "https://u:p@db", "https://db?x=1", "https://db:99999"])
def test_url_with_unusable_parts_aborts(url):
    result = _endpoint({"INFLUXDB_TOKEN": "x", "QUESTDB_URL": url})
    assert result.returncode != 0
    assert "QUESTDB_URL" in result.stderr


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
