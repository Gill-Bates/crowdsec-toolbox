#!/usr/bin/env python3
#
# crowdsec-metrics-exporter/app/questdb.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""
QuestDB integration. The client (ILP-over-HTTP writes, /exec SQL, dedup gate, TTL, rollup
retention, version check) lives in the external ``gillbates-questdb-client`` package; this
module binds it to the exporter's settings and log helpers and keeps the function names
`main.py` calls. Line protocol formatting is shared with InfluxDB (see `app.influxdb`).
"""

import time

from gillbates_questdb_client import (
    LogSink,
    QuestDBClient,
    QuestDBConfig,
    QuestDBQueryError,
    RetentionEngine,
    RetentionPolicy,
    RetentionStatus,
    Rollup,
)

from .config import (
    QUESTDB_DOWNSAMPLING,
    QUESTDB_DOWNSAMPLING_PROFILES,
    QUESTDB_PASSWORD,
    QUESTDB_PORT,
    QUESTDB_TOKEN,
    QUESTDB_TTL_DAYS,
    QUESTDB_URL,
    QUESTDB_USE_HTTPS,
    QUESTDB_USERNAME,
    QUESTDB_VALIDATE_CERTIFICATE,
    REQUEST_TIMEOUT_CAP,
)
from .logger import print_debug, print_error, print_info, print_success, print_warning

__all__ = [
    "apply_questdb_retention",
    "build_client",
    "ensure_questdb_table",
    "ensure_questdb_version",
    "send_to_questdb",
]


# Call-time lookups keep the print_* helpers patchable and the log format the exporter's own.
def _debug(message: str) -> None:
    print_debug(message)


def _info(message: str) -> None:
    print_info(message)


def _success(message: str) -> None:
    print_success(message)


def _warning(message: str) -> None:
    print_warning(message)


def _error(message: str) -> None:
    print_error(message)


_LOG = LogSink(debug=_debug, info=_info, success=_success, warning=_warning, error=_error)


def build_client(
    *,
    transport=None,
    sleep=time.sleep,
) -> QuestDBClient:
    """Build the client from the exporter's settings; the keyword arguments exist for tests."""
    return QuestDBClient(
        QuestDBConfig(
            host=QUESTDB_URL,
            port=QUESTDB_PORT,
            https=QUESTDB_USE_HTTPS,
            token=QUESTDB_TOKEN,
            username=QUESTDB_USERNAME,
            password=QUESTDB_PASSWORD,
            verify_certificate=QUESTDB_VALIDATE_CERTIFICATE,
            timeout=REQUEST_TIMEOUT_CAP,
        ),
        log=_LOG,
        duplicate_cleanup_hint="See the duplicate cleanup runbook in docs/reference/metrics-backends.md",
        transport=transport,
        sleep=sleep,
    )


# One server per process: the client caches the version verdict and the table-gate results.
_CLIENT = build_client()
# One attempt plus three retries match the client's backoff ladder; main.py runs the dedup gate first.
_WRITE_RETRIES = 3


def send_to_questdb(line_protocol_data: str) -> bool:
    """Send line protocol data to QuestDB's `/write` endpoint; True on HTTP 200 or 204."""
    return _CLIENT.write(line_protocol_data, retries=_WRITE_RETRIES)


def ensure_questdb_version() -> bool:
    """Accept a QuestDB server of major version 10 or newer; the verdict is cached per process."""
    return _CLIENT.ensure_version()


def ensure_questdb_table(table: str, keys: tuple[str, ...]) -> bool:
    """Make sure the table exists with verified deduplication before it is written."""
    return _CLIENT.ensure_table(table, keys)


def _execute_retention(sql: str) -> list:
    rows = _CLIENT.query(sql, warning_prefix="QuestDB retention statement failed")
    if rows is None:
        message = "QuestDB retention statement failed"
        raise QuestDBQueryError(message)
    return rows


_RETENTION = RetentionEngine(_execute_retention, state_table="_crowdsec_exporter_retention")


def apply_questdb_retention(table: str, *, include_rollup: bool = True) -> bool:
    """Apply retention after the successful write and report whether it failed."""
    profile = QUESTDB_DOWNSAMPLING if include_rollup else ""
    raw_days, interval = QUESTDB_DOWNSAMPLING_PROFILES.get(profile, (0, ""))
    full_days = QUESTDB_TTL_DAYS or 0
    rollups = (alert_rollup(table, interval),) if profile else ()
    policy = RetentionPolicy(table, rollups=rollups, raw_days=raw_days, full_days=full_days, view_days=full_days)
    return _RETENTION.run(policy).status is not RetentionStatus.FAILED


def alert_rollup(table: str, interval: str) -> Rollup:
    """Keep alert counts by host, country and scenario."""
    return Rollup(
        table,
        interval,
        dimensions=("host", "country", "scenario"),
        aggregates=(
            ("decisions_count", "count", ""),
            ("events_count_sum", "sum", "events_count"),
            ("events_count_max", "max", "events_count"),
        ),
    )
