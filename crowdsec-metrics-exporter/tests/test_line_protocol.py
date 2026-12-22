#!/usr/bin/env python3
#
# crowdsec-metrics-exporter/tests/test_line_protocol.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Line protocol escaping per backend (InfluxDB unless a test says QuestDB), dedup keys as tags,
# record-id and coordinate robustness, and the transport warnings of the InfluxDB path.
import re
import ssl

import httpx2
import pytest
from gillbates_influxdb_client import InfluxDBClient, escape_string_field, escape_tag

import main
from app import events, influxdb
from app.influxdb import format_influxdb_line_protocol, parse_timestamp_ns

ALERT = {
    "ip_address": "203.0.113.7",
    "as_name": "Example Net, Inc",
    "as_number": 64500,
    "country": "DE",
    "scenario": "crowdsecurity/ssh bf",
    "start_at": "2026-01-02T03:04:05Z",
    "message": 'say "hi"\\',
}
GOOD = {"id": 1, "start_at": "2026-01-02T03:04:05Z"}


def _tag_keys(line: str) -> set[str]:
    """Tag keys of a line: the section between the first comma and the first unescaped space."""
    head = re.split(r"(?<!\\) ", line, maxsplit=1)[0]
    return {pair.split("=", 1)[0] for pair in re.split(r"(?<!\\),", head)[1:]}


def test_tag_values_escape_comma_equals_and_space():
    assert escape_tag("a,b=c d") == "a\\,b\\=c\\ d"
    assert escape_tag("") == ""


def test_string_field_escapes_backslash_before_quote():
    assert escape_string_field('a"b\\') == '"a\\"b\\\\"'
    assert escape_string_field("") == '""'


def test_alert_line_has_escaped_tags_and_utc_nanosecond_timestamp():
    line = format_influxdb_line_protocol(ALERT, "host name", host="h1")
    assert line.startswith("host\\ name,")
    assert "as_name=Example\\ Net\\,\\ Inc" in line
    assert line.endswith(" 1767323045000000000")


@pytest.mark.parametrize("events_count", ["abc", True, 1.5, None])
def test_non_integer_events_count_is_dropped_not_written_raw(events_count):
    # A raw non-integer field value would make the whole ILP batch invalid; the point keeps its other fields.
    line = format_influxdb_line_protocol({**ALERT, "events_count": events_count}, "h")
    assert "events_count=" not in line
    assert "message=" in line
    assert " events_count=7," in format_influxdb_line_protocol({**ALERT, "events_count": 7}, "h")


@pytest.mark.parametrize("start_at", [None, "", "not a date"])
def test_alert_without_parseable_start_is_skipped(start_at):
    assert format_influxdb_line_protocol({**ALERT, "start_at": start_at}, "h") is None


@pytest.mark.parametrize("alert_id", [None, "x", [1]])
def test_alert_with_an_unusable_alert_id_is_skipped_not_raised(alert_id):
    assert format_influxdb_line_protocol({**ALERT, "alert_id": alert_id}, "h") is None


@pytest.mark.parametrize("field", ["ip_address", "as_name", "message"])
@pytest.mark.parametrize("value", [123, ["x"], {"k": "v"}])
def test_non_text_fields_do_not_abort_the_export(field, value):
    assert format_influxdb_line_protocol({**ALERT, "alert_id": 1, field: value}, "h") is not None


@pytest.fixture
def run_main(monkeypatch, isolated_main, sent_payloads):
    """Return a runner that executes main() over the given decisions and yields (exit code, payloads)."""

    def run(decisions):
        monkeypatch.setattr(isolated_main, "get_crowdsec_decisions", lambda: decisions)
        return isolated_main.main(), sent_payloads

    return run


def test_main_exports_valid_alerts_but_exits_1_when_one_has_no_timestamp(run_main):
    bad = {"id": 2, "start_at": None}
    code, sent = run_main([GOOD, bad])
    assert code == 1
    assert len(sent) == 1
    assert sent[0].count("\n") == 0
    assert sent[0].endswith(" 1767323045000000000")


def test_main_with_only_untimestamped_alerts_sends_nothing_and_exits_1(run_main):
    code, sent = run_main([{"id": 2, "start_at": ""}])
    assert code == 1
    assert sent == []


def test_main_skips_non_text_scenario_and_marks_run_incomplete(run_main):
    good = {**GOOD, "scenario": "crowdsecurity/ssh"}
    malformed = {**GOOD, "id": 2, "scenario": 42}
    code, sent = run_main([good, malformed])
    assert code == 1
    assert len(sent) == 1
    assert "scenario=ssh" in sent[0]


def test_empty_tags_are_dropped_and_as_name_falls_back():
    tags = _tag_keys(format_influxdb_line_protocol({"start_at": "2026-01-02T03:04:05Z"}, "h"))
    assert "as_name" in tags
    assert "ip_address" not in tags


def test_alert_dedup_keys_are_tags_not_fields():
    # QuestDB rejects UPSERT KEYS that are field columns.
    tags = _tag_keys(format_influxdb_line_protocol(ALERT, "h", host="h1")) | {"timestamp"}
    assert set(main.ALERT_DEDUP_KEYS) <= tags


def test_event_dedup_keys_are_tags_not_fields():
    line = events.format_event_line_protocol(
        "m", host="h1", alert_id=7, event_seq=0, scenario="s", ip="203.0.113.7", meta={}, timestamp_ns=1
    )
    assert "host" in events.DEDUP_KEYS
    assert set(events.DEDUP_KEYS) <= _tag_keys(line) | {"timestamp"}


def test_control_characters_are_replaced_in_tags_and_string_fields():
    assert escape_tag("a\r\nb\x00c") == "a\\ \\ b\\ c"
    assert escape_string_field("x\ny\rz") == '"x y z"'
    # Tab is valid in both and stays untouched.
    assert escape_tag("a\tb") == "a\tb"


def test_crowdsec_metadata_with_line_breaks_yields_single_lines():
    alert = {**ALERT, "as_name": "Evil\nNet", "scenario": "s\r\nx", "message": "GET /a\nb\r"}
    line = format_influxdb_line_protocol(alert, "h", host="h\n1")
    assert "\n" not in line and "\r" not in line

    meta = {"http_path": "/a\r\nb", "http_verb": "GET\n", "target_fqdn": "a\nb.example"}
    line = events.format_event_line_protocol(
        "m", host="h", alert_id=1, event_seq=0, scenario="s\n", ip="1.2.3.4", meta=meta, timestamp_ns=1
    )
    assert "\n" not in line and "\r" not in line
    assert 'http_path="/a  b"' in line


def test_naive_start_at_is_read_as_utc():
    line = format_influxdb_line_protocol({**ALERT, "start_at": "2026-01-02T03:04:05"}, "h")
    assert line.endswith(" 1767323045000000000")


def test_null_meta_value_is_not_exported_as_the_text_none():
    meta = events._meta_to_dict({"meta": [{"key": "target_user", "value": None}, {"key": "http_path", "value": "/x"}]})
    assert meta == {"target_user": "", "http_path": "/x"}


def test_parse_timestamp_ns_takes_first_parseable_candidate():
    assert parse_timestamp_ns("2026-01-02T03:04:05Z", "") == 1767323045000000000
    assert parse_timestamp_ns("", "2026-01-02T03:04:05Z") == 1767323045000000000
    assert parse_timestamp_ns("bad", None) is None
    assert parse_timestamp_ns(" 2026-01-02T03:04:05Z ") == 1767323045000000000
    assert parse_timestamp_ns("2026-01-02T03:04:05.123456Z") == 1767323045123456000
    # Float arithmetic on purpose: points stored by earlier runs were written with exactly this value.
    assert parse_timestamp_ns("2026-12-17T18:48:39.987654+00:00") == int(1797533319.987654 * 1e9)


def test_event_without_any_timestamp_is_skipped_and_counted():
    alerts = [
        {"id": 1, "start_at": "2026-01-02T03:04:05Z", "events": [{"meta": []}]},
        {
            "id": 2,
            "start_at": "",
            "events": [{"meta": []}, {"meta": [{"key": "timestamp", "value": "2026-01-02T03:04:05Z"}]}],
        },
    ]
    lines, skipped = events.build_event_lines(alerts, "m", host="h")
    assert skipped == 1
    assert len(lines) == 2
    assert all(line.endswith(" 1767323045000000000") for line in lines)


def test_malformed_event_and_non_text_scenario_are_skipped_and_counted():
    alerts = [
        {"id": 1, "start_at": "2026-01-02T03:04:05Z", "scenario": "bad", "events": [{"meta": []}, "bad"]},
        {"id": 2, "start_at": "2026-01-02T03:04:05Z", "scenario": 42, "events": [{"meta": []}]},
    ]
    lines, skipped = events.build_event_lines(alerts, "m", host="h")
    assert len(lines) == 1
    assert skipped == 2


def test_non_list_event_details_are_skipped_and_counted():
    lines, skipped = events.build_event_lines(
        [{"id": 1, "start_at": "2026-01-02T03:04:05Z", "events": 3}], "m", host="h"
    )
    assert lines == []
    assert skipped == 1


def test_main_exits_1_but_exports_valid_events_when_one_has_no_timestamp(monkeypatch, sent_payloads):
    alerts = [
        {"id": 1, "start_at": "2026-01-02T03:04:05Z", "events": [{"meta": []}]},
        {"id": 2, "start_at": "", "events": [{"meta": []}]},
    ]
    monkeypatch.setattr(main, "get_crowdsec_alerts", lambda _since: alerts)
    assert main.export_events("host") is False
    assert len(sent_payloads) == 1
    assert sent_payloads[0].count("\n") == 0


@pytest.mark.parametrize(
    ("field", "value"),
    [
        *[("latitude", v) for v in (None, "abc", "nan", float("inf"), 91)],
        *[("longitude", v) for v in (None, "abc", "nan", float("inf"), 181)],
    ],
)
def test_invalid_coordinate_is_left_out_of_the_line(field, value):
    line = format_influxdb_line_protocol({**ALERT, "latitude": 48.1, "longitude": 11.5, field: value}, "h")
    assert f"{field}=" not in line
    other = "longitude" if field == "latitude" else "latitude"
    assert f"{other}=" in line


@pytest.mark.parametrize("source", [None, ["203.0.113.7"], "203.0.113.7"])
def test_non_dict_source_does_not_crash_main_and_valid_data_is_exported(run_main, source):
    code, sent = run_main([{**GOOD, "source": source}, {**GOOD, "id": 2}])
    assert code == 0
    assert sent[0].count("\n") == 1


def test_non_dict_decision_is_skipped_and_the_run_exits_1(run_main):
    code, sent = run_main([GOOD, "oops", 7, None])
    assert code == 1
    assert len(sent) == 1
    assert sent[0].count("\n") == 0


@pytest.mark.parametrize(
    "bad_id",
    [{}, {"id": None}, {"id": "abc"}, {"id": 1.5}, {"id": True}, {"id": -3}, {"id": ""}],
    ids=["missing", "none", "text", "float", "bool", "negative", "empty"],
)
def test_alert_with_missing_or_invalid_id_is_skipped_without_substitute_id(run_main, bad_id):
    code, sent = run_main([{"start_at": "2026-01-02T03:04:05Z", **bad_id}, GOOD, {**GOOD, "id": "7"}])
    assert code == 1
    assert len(sent) == 1
    lines = sent[0].split("\n")
    assert len(lines) == 2
    assert [re.search(r",alert_id=(\d+) ", line).group(1) for line in lines] == ["1", "7"]


@pytest.mark.parametrize("bad_id", [None, "abc", 1.5, True], ids=["missing", "text", "float", "bool"])
def test_event_alert_with_missing_or_invalid_id_is_skipped_and_counted(bad_id):
    alerts = [
        {"id": bad_id, "start_at": "2026-01-02T03:04:05Z", "events": [{"meta": []}]},
        {"id": 5, "start_at": "2026-01-02T03:04:05Z", "events": [{"meta": []}]},
    ]
    lines, skipped = events.build_event_lines(alerts, "m", host="h")
    assert skipped == 1
    assert len(lines) == 1
    assert "alert_id=5" in lines[0]


def test_missing_event_alert_id_makes_the_event_export_fail(monkeypatch, sent_payloads):
    alerts = [{"start_at": "2026-01-02T03:04:05Z", "events": [{"meta": []}]}, {**GOOD, "events": [{"meta": []}]}]
    monkeypatch.setattr(main, "get_crowdsec_alerts", lambda _since: alerts)
    assert main.export_events("host") is False
    assert len(sent_payloads) == 1


def test_missing_as_number_is_not_written_as_the_tag_none():
    line = format_influxdb_line_protocol({**ALERT, "as_number": None}, "h")
    assert "None" not in line
    assert "as_number=0" in line


@pytest.mark.parametrize(
    ("use_https", "validate", "warns"),
    [(False, True, True), (True, False, True), (True, True, False)],
    ids=["plain-http", "no-cert-validation", "verified-https"],
)
def test_insecure_transport_only_warns(monkeypatch, use_https, validate, warns):
    messages = []
    monkeypatch.setattr(main, "INFLUXDB_USE_HTTPS", use_https)
    monkeypatch.setattr(main, "INFLUXDB_VALIDATE_CERTIFICATE", validate)
    monkeypatch.setattr(main, "print_warning", messages.append)
    main.warn_insecure_transport()
    assert bool(messages) is warns


def _influx_main(monkeypatch, *, use_https, validate):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("main must not prompt or contact a third party")

    monkeypatch.setattr("builtins.input", forbidden)
    monkeypatch.setattr(httpx2.Client, "send", forbidden)
    monkeypatch.setattr(main, "METRICS_BACKEND", "influxdb2")
    monkeypatch.setattr(main, "INFLUXDB_USE_HTTPS", use_https)
    monkeypatch.setattr(main, "INFLUXDB_VALIDATE_CERTIFICATE", validate)


def _influx_run(monkeypatch):
    monkeypatch.setattr(main, "get_crowdsec_decisions", lambda: [GOOD])
    return main.main()


@pytest.mark.usefixtures("isolated_main")
@pytest.mark.parametrize(("use_https", "validate"), [(False, True), (True, False)])
def test_main_on_influxdb_neither_prompts_nor_contacts_a_third_party(monkeypatch, use_https, validate):
    sent = []
    _influx_main(monkeypatch, use_https=use_https, validate=validate)
    monkeypatch.setattr(main, "send_to_influxdb", lambda payload: sent.append(payload) or True)
    assert _influx_run(monkeypatch) == 0
    assert len(sent) == 1


def _wire(monkeypatch, handler, *, use_https=True, validate=True):
    """Route `send_to_influxdb` through an in-memory httpx transport and capture its log output."""
    logs = []
    monkeypatch.setattr(influxdb, "INFLUXDB_USE_HTTPS", use_https)
    monkeypatch.setattr(influxdb, "INFLUXDB_VALIDATE_CERTIFICATE", validate)
    monkeypatch.setattr(influxdb, "INFLUXDB_TOKEN", "secret-token")
    monkeypatch.setattr(influxdb, "print_error", lambda message: logs.append(f"error: {message}"))
    monkeypatch.setattr(
        influxdb,
        "InfluxDBClient",
        lambda config, **kwargs: InfluxDBClient(config, transport=httpx2.MockTransport(handler), **kwargs),
    )
    return logs


LINE = "h,ip_address=1.2.3.4 alert_id=1 1767323045000000000"


def test_send_posts_one_batch_with_token_org_bucket_and_confirms_only_204(monkeypatch):
    requests_seen = []

    def handler(request):
        requests_seen.append(request)
        return httpx2.Response(204)

    _wire(monkeypatch, handler)
    assert influxdb.send_to_influxdb(LINE + "\n" + LINE) is True
    (request,) = requests_seen
    assert request.url.path == "/api/v2/write"
    assert dict(request.url.params) == {"org": "myOrg", "bucket": "crowdsec", "precision": "ns"}
    assert request.headers["Authorization"] == "Token secret-token"
    assert request.content.decode() == LINE + "\n" + LINE + "\n"


@pytest.mark.parametrize(
    ("status", "expect"),
    [
        (401, "InfluxDB API error: 401 - denied"),
        (404, "InfluxDB API error: 404 - denied"),
        (200, "InfluxDB API error: 200 - denied"),
        (503, "InfluxDB API error: 503 - denied"),
    ],
)
def test_send_fails_on_every_status_but_204_and_does_not_retry(monkeypatch, status, expect):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx2.Response(status, text="denied")

    logs = _wire(monkeypatch, handler)
    assert influxdb.send_to_influxdb(LINE) is False
    assert logs == [f"error: {expect}"]
    assert len(calls) == 1
    assert "secret-token" not in logs[0]


def test_send_reports_a_connection_failure_without_the_token(monkeypatch):
    def handler(request):
        raise httpx2.ConnectError("refused", request=request)

    logs = _wire(monkeypatch, handler)
    assert influxdb.send_to_influxdb(LINE) is False
    assert logs[0].startswith("error: Connection error to InfluxDB:")
    assert "secret-token" not in logs[0]


def test_send_reports_a_tls_handshake_failure_as_ssl_error(monkeypatch):
    def handler(request):
        raise httpx2.ConnectError("handshake rejected", request=request) from ssl.SSLError("bad certificate")

    logs = _wire(monkeypatch, handler)
    assert influxdb.send_to_influxdb(LINE) is False
    assert logs[0].startswith("error: SSL/TLS error:")


@pytest.mark.usefixtures("isolated_main")
def test_tls_handshake_failure_on_the_write_still_exits_1(monkeypatch):
    def handler(request):
        raise httpx2.ConnectError("handshake rejected", request=request) from ssl.SSLError("bad certificate")

    _wire(monkeypatch, handler)
    _influx_main(monkeypatch, use_https=True, validate=True)
    assert _influx_run(monkeypatch) == 1


def test_https_uses_the_hardened_context_and_keeps_certificate_semantics(monkeypatch):
    monkeypatch.setattr(influxdb, "INFLUXDB_USE_HTTPS", True)
    monkeypatch.setattr(influxdb, "INFLUXDB_VALIDATE_CERTIFICATE", True)
    monkeypatch.setattr(influxdb, "INFLUXDB_TOKEN", "t")
    context = influxdb._build_config().ssl_context
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    assert context.maximum_version == ssl.TLSVersion.TLSv1_3
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname
    assert all(c["name"] != "AES128-SHA" for c in context.get_ciphers())
    monkeypatch.setattr(influxdb, "INFLUXDB_VALIDATE_CERTIFICATE", False)
    assert influxdb._build_config().ssl_context.verify_mode == ssl.CERT_NONE


def test_send_without_a_token_fails_before_any_request(monkeypatch):
    calls = []
    logs = _wire(monkeypatch, lambda request: calls.append(request) or httpx2.Response(204))
    monkeypatch.setattr(influxdb, "INFLUXDB_TOKEN", "")
    assert influxdb.send_to_influxdb(LINE) is False
    assert logs == ["error: Invalid InfluxDB write configuration: InfluxDB 2.x requires token"]
    assert calls == []


@pytest.mark.parametrize(("use_https", "validate"), [(False, True), (True, False)])
def test_insecure_transport_stays_a_warning_not_a_config_error(monkeypatch, use_https, validate):
    # The package would reject these settings by default; the exporter opts in and only warns.
    monkeypatch.setattr(influxdb, "INFLUXDB_URL", "influx.example.org")
    monkeypatch.setattr(influxdb, "INFLUXDB_USE_HTTPS", use_https)
    monkeypatch.setattr(influxdb, "INFLUXDB_VALIDATE_CERTIFICATE", validate)
    monkeypatch.setattr(influxdb, "INFLUXDB_TOKEN", "t")
    assert influxdb._build_config().allow_insecure is True


@pytest.mark.parametrize("value", ["a\\", "a\\ b", "a\\,b"])
def test_backslash_before_a_separator_skips_the_alert_instead_of_poisoning_the_batch(value):
    assert format_influxdb_line_protocol({**ALERT, "scenario": value}, "h") is None


def test_main_names_invalid_data_as_a_reason_for_skipped_alerts(run_main, capsys):
    code, sent = run_main([GOOD, {**GOOD, "id": 2, "scenario": "bad\\"}])
    assert code == 1
    assert len(sent) == 1
    assert "1 alert(s) skipped for invalid data or lack of a usable timestamp" in capsys.readouterr().err


def test_backslash_before_a_separator_skips_the_event_and_counts_it():
    alert = {
        "id": 1,
        "start_at": "2026-01-02T03:04:05Z",
        "events": [{"meta": [{"key": "target_user", "value": "x\\"}]}],
    }
    lines, skipped = events.build_event_lines([alert], "m", host="h")
    assert (lines, skipped) == ([], 1)


@pytest.mark.parametrize("value", ["2300-01-01T00:00:00Z", "0001-01-01T00:00:00Z", "2262-04-12T00:00:00Z"])
def test_timestamp_outside_the_int64_nanosecond_range_is_rejected(value):
    assert parse_timestamp_ns(value) is None
    assert parse_timestamp_ns(value, "2026-01-02T03:04:05Z") == 1767323045000000000


def test_timestamp_inside_the_int64_nanosecond_range_is_kept():
    assert parse_timestamp_ns("1970-01-01T00:00:00Z") == 0
    assert parse_timestamp_ns("2200-01-01T00:00:00Z") == int(7258118400 * 1e9)


@pytest.mark.parametrize(
    ("value", "expected"), [(10**400, None), (0, 0.0), (True, None), ("nan", None), (float("inf"), None)]
)
def test_coordinate_handles_overflow_and_invalid_values(value, expected):
    assert influxdb._coordinate(value, 90.0) == expected


@pytest.mark.parametrize("meta", [123, True, {}, "", "abc"])
def test_event_with_non_list_meta_is_skipped_and_later_events_are_kept(meta):
    good = {"meta": [{"key": "timestamp", "value": "2026-01-02T03:04:05Z"}]}
    alerts = [{"id": 1, "start_at": "2026-01-02T03:04:05Z", "scenario": "a/b", "events": [{"meta": meta}, good]}]
    lines, skipped = events.build_event_lines(alerts, "m", host="h")
    assert (len(lines), skipped) == (1, 1)


@pytest.mark.parametrize("meta", [None, []])
def test_missing_null_or_empty_meta_is_not_an_error(meta):
    assert events._meta_to_dict({"meta": meta}) == {}
    assert events._meta_to_dict({}) == {}


@pytest.mark.parametrize("bad_events", [False, 0, {}, "", 5])
def test_non_list_events_of_any_falsiness_are_skipped_and_counted(bad_events):
    alerts = [
        {"id": 1, "start_at": "2026-01-02T03:04:05Z", "scenario": "a/b", "events": bad_events},
        {"id": 2, "start_at": "2026-01-02T03:04:05Z", "scenario": "a/b", "events": [{"meta": []}]},
    ]
    lines, skipped = events.build_event_lines(alerts, "m", host="h")
    assert (len(lines), skipped) == (1, 1)


@pytest.mark.parametrize("missing", [None, []])
def test_alert_without_events_is_not_skipped(missing):
    alerts = [{"id": 1, "start_at": "2026-01-02T03:04:05Z", "scenario": "a/b", "events": missing}]
    assert events.build_event_lines(alerts, "m", host="h") == ([], 0)


# -- QuestDB escaping -------------------------------------------------------------------


@pytest.mark.parametrize(("value", "tag"), [("a\\b", "a\\\\b"), ("a\\ b", "a\\\\\\ b"), ("end\\", "end\\\\")])
def test_questdb_doubles_backslashes_in_tags_instead_of_skipping(value, tag):
    line = format_influxdb_line_protocol({**ALERT, "scenario": value, "events_count": 7}, "t", questdb=True)
    assert f",scenario={tag} " in line
    assert " events_count=7," in line


def test_questdb_lines_stay_single_lines():
    line = format_influxdb_line_protocol(
        {**ALERT, "as_name": "Evil\nNet", "message": "a\r\nb"}, "t", host="h\n1", questdb=True
    )
    assert "\n" not in line and "\r" not in line
    assert 'message="a  b"' in line


def test_questdb_event_keeps_a_trailing_backslash():
    alert = {
        "id": 1,
        "start_at": "2026-01-02T03:04:05Z",
        "events": [{"meta": [{"key": "target_user", "value": "x\\\ny\\"}]}],
    }
    lines, skipped = events.build_event_lines([alert], "t", host="h", questdb=True)
    assert skipped == 0
    assert "target_user=x\\\\\\ y\\\\ " in lines[0]
