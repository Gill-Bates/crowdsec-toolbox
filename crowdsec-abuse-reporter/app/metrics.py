#!/usr/bin/env python3
#
# crowdsec-abuse-reporter/app/metrics.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Optional export of abuse-report outcomes to InfluxDB 2.x or QuestDB.

Mirrors crowdsec-metrics-exporter: the same METRICS_BACKEND / INFLUXDB_* /
QUESTDB_* settings and the same InfluxDB Line Protocol payload. InfluxDB goes
through gillbates-influxdb-client, QuestDB through gillbates-questdb-client.
"""

import math
import re
import shutil
import socket
import time
from datetime import UTC, datetime, timedelta
from enum import IntEnum
from pathlib import Path

import httpx2
from gillbates_influxdb_client import (
    InfluxDBClient,
    InfluxDBConfig,
    InfluxDBError,
    InfluxDBUnavailableError,
    InfluxDBWriteError,
    RetryPolicy,
    escape_measurement,
    escape_string_field,
    escape_tag,
)
from gillbates_questdb_client import (
    LogSink,
    QuestDBClient,
    QuestDBConfig,
    QuestDBConfigError,
    QuestDBInterruptedError,
    QuestDBQueryError,
    QuestDBWriteError,
    RaisingQuestDBClient,
    RetentionEngine,
    RetentionPolicy,
    RetentionStatus,
    Rollup,
    escape_questdb_measurement,
    escape_questdb_string_field,
    escape_questdb_tag_value,
)

from app.config import (
    INFLUXDB_BUCKET,
    INFLUXDB_ORGANIZATION,
    INFLUXDB_PORT,
    INFLUXDB_TOKEN,
    INFLUXDB_URL,
    INFLUXDB_USE_HTTPS,
    INFLUXDB_VALIDATE_CERTIFICATE,
    METRICS_BACKEND,
    METRICS_ENABLED,
    QUESTDB_DOWNSAMPLING,
    QUESTDB_DOWNSAMPLING_PROFILES,
    QUESTDB_PASSWORD,
    QUESTDB_PORT,
    QUESTDB_TABLE,
    QUESTDB_TOKEN,
    QUESTDB_TTL,
    QUESTDB_TTL_DAYS,
    QUESTDB_URL,
    QUESTDB_USE_HTTPS,
    QUESTDB_USERNAME,
    QUESTDB_VALIDATE_CERTIFICATE,
)
from app.database import DB_PATH
from app.logger import print_config_info, print_debug, print_error, print_info, print_warning
from app.outbox import (
    OutboxError,
    ack_metric_points,
    average_metric_point_bytes,
    count_metric_points,
    load_metric_points,
    prune_metric_outbox,
    spool_metric_points,
)

HOST_HOSTNAME_PATH = Path("/run/host/hostname")

# Upper bound on the points sent in one request. After a long outage the spool
# can hold far more than a single run produced; the remainder follows on the next
# run rather than in one oversized POST.
_FLUSH_BATCH_LIMIT = 5000

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")

# Columns that identify a report point, passed to QuestDB's
# `DEDUP ENABLE UPSERT KEYS`. These are exactly the tag columns written by
# `format_report_line()` plus the designated timestamp, which must come first —
# i.e. the same identity InfluxDB 2.x derives from series + timestamp and
# overwrites on its own. Re-writing a batch therefore updates rows instead of
# appending copies.
#
# `alert_id` is a field, not a tag; `format_report_line()` instead adds
# `alert_id % 1000` ns to the timestamp, so equal-tag alerts keep distinct keys.
#
# This does **not** replace the SQLite claim protocol. Deduplication makes
# storage idempotent; it cannot decide whether a mail may be sent, since that
# decision happens before the write and needs an atomic compare-and-set.
DEDUP_KEYS = (
    "timestamp",
    "host",
    "ip_address",
    "scenario",
    "status",
    "country",
    "as_number",
    "as_name",
)


def get_source_host() -> str:
    """Read the Docker host name, or the local host name for direct runs."""
    try:
        hostname = HOST_HOSTNAME_PATH.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return socket.gethostname()
    if not hostname or any(char in hostname for char in "\r\n\x00"):
        raise ValueError(f"Host hostname file is invalid: {HOST_HOSTNAME_PATH}")
    return hostname


def _tag(value: object) -> str:
    """Escape a tag value for the configured backend without dropping the point."""
    if METRICS_BACKEND == "questdb":
        # Control characters become spaces as on InfluxDB; the QuestDB helper raises on line breaks.
        return escape_questdb_tag_value(_CONTROL_CHARS.sub(" ", str(value)))
    try:
        return escape_tag(str(value))
    except ValueError:
        return escape_tag(str(value).replace("\\", "/"))


def _measurement(value: object) -> str:
    """Escape a measurement name with the same rules as `_tag`."""
    text = str(value)
    if METRICS_BACKEND == "questdb":
        try:
            return escape_questdb_measurement(_CONTROL_CHARS.sub(" ", text))
        except ValueError:
            return escape_questdb_measurement(_CONTROL_CHARS.sub(" ", text).replace("\\", "/"))
    try:
        return escape_measurement(text)
    except ValueError:
        return escape_measurement(text.replace("\\", "/"))


def _string_field(value: str) -> str:
    if METRICS_BACKEND == "questdb":
        return escape_questdb_string_field(_CONTROL_CHARS.sub(" ", value))
    return escape_string_field(value)


def format_report_line(
    measurement: str,
    *,
    host: str | None = None,
    alert_id: int,
    ip: str,
    scenario: str,
    status: str,
    recipient: str,
    error: str | None,
    country: str,
    as_number: str,
    as_name: str,
    processing_time: float,
    timestamp: datetime | None = None,
) -> str:
    """Build one line-protocol point for a finalized report."""
    tags = {
        "ip_address": ip,
        "scenario": scenario,
        "status": status,
        "country": country,
        "as_number": as_number,
        "as_name": as_name,
    }
    if host:
        tags["host"] = host
    tags_str = ",".join(f"{key}={_tag(value)}" for key, value in tags.items() if value)
    elapsed = float(processing_time)
    if not math.isfinite(elapsed):
        raise ValueError(f"processing_time must be finite, got {elapsed!r}")
    fields = [
        f"alert_id={int(alert_id)}i",
        f"abuse_email={_string_field(str(recipient))}",
        f"processing_time={elapsed}",
        # Always written, even empty: ILP creates a column lazily on its first
        # point, so a conditional field would leave `error_message` missing
        # from the table until the first failed report — and a dashboard
        # query that selects it as a plain column fails with QuestDB's
        # "Invalid column" until then.
        f"error_message={_string_field(error or '')}",
    ]

    ts = timestamp or datetime.now(UTC)
    ts_us = (ts.astimezone(UTC) - _EPOCH) // timedelta(microseconds=1)
    # Free ns digits keep same-tag, same-time alerts apart; alert_id 0 keeps offset 0.
    ts_ns = ts_us * 1000 + max(int(alert_id), 0) % 1000
    head = _measurement(measurement) + (f",{tags_str}" if tags_str else "")
    return f"{head} {','.join(fields)} {ts_ns}"


def measurement_name(hostname: str) -> str:
    """Same rule as crowdsec-metrics-exporter: QuestDB table vs. hostname."""
    return QUESTDB_TABLE if METRICS_BACKEND == "questdb" else hostname


def _influxdb_config() -> InfluxDBConfig:
    return InfluxDBConfig(
        host=INFLUXDB_URL,
        port=INFLUXDB_PORT,
        https=INFLUXDB_USE_HTTPS,
        token=INFLUXDB_TOKEN,
        organization=INFLUXDB_ORGANIZATION,
        bucket=INFLUXDB_BUCKET,
        verify_certificate=INFLUXDB_VALIDATE_CERTIFICATE,
        # Deliberate: plain HTTP or an unverified certificate is the operator's choice.
        allow_insecure=True,
    )


# Statuses that say the data itself can never be stored.
_REJECTED_STATUSES = frozenset({400, 413, 422})


def send_to_influxdb(payload: str) -> bool:
    """Write the batch; False on an outage.

    Raises:
        MetricsRejectedError: The server rejected the data for good.
        MetricsConfigError: Credentials, target or endpoint are wrong.
    """
    protocol = "https" if INFLUXDB_USE_HTTPS else "http"
    url = f"{protocol}://{INFLUXDB_URL}:{INFLUXDB_PORT}/api/v2/write"
    attempts = RetryPolicy().max_attempts

    def on_retry(error: InfluxDBError, retries: int, delay: float) -> None:
        print_warning(f"Metrics write failed (attempt {retries}/{attempts}): {error} — retrying in {delay:.1f}s")

    try:
        with InfluxDBClient(_influxdb_config(), on_retry=on_retry) as client:
            # One request, so a rejection never discards lines that were not sent yet.
            client.write(payload, batch_size=_FLUSH_BATCH_LIMIT)
    except InfluxDBUnavailableError as e:
        if e.status_code is None:
            print_error(f"Connection error to InfluxDB at {url}: {e}")
        else:
            print_error(f"InfluxDB API error: {e.status_code} - {e.body[:500]}")
        return False
    except InfluxDBWriteError as e:
        message = f"InfluxDB API error: {e.status_code} - {e.body[:500]}"
        if e.retention_drop or e.status_code in _REJECTED_STATUSES:
            raise MetricsRejectedError(message) from e
        raise MetricsConfigError(message) from e
    except InfluxDBError as e:
        raise MetricsConfigError(f"InfluxDB API error: {e.status_code} - {e.body[:500]}") from e
    except ValueError as e:
        raise MetricsConfigError(f"Invalid InfluxDB write configuration: {e}") from e
    return True


def build_client(
    *,
    transport=None,
    sleep=time.sleep,
) -> QuestDBClient:
    """Build the QuestDB client from the reporter's settings; the keyword arguments exist for tests."""
    return QuestDBClient(
        QuestDBConfig(
            host=QUESTDB_URL,
            port=QUESTDB_PORT,
            https=QUESTDB_USE_HTTPS,
            token=QUESTDB_TOKEN,
            username=QUESTDB_USERNAME,
            password=QUESTDB_PASSWORD,
            verify_certificate=QUESTDB_VALIDATE_CERTIFICATE,
        ),
        log=_LOG,
        duplicate_cleanup_hint="See the duplicate cleanup runbook in docs/reference/metrics-backends.md",
        transport=transport,
        sleep=sleep,
    )


# Call-time lookups keep the print_* helpers patchable and the reporter's log format.
def _debug(message: str) -> None:
    print_debug(message)


def _info(message: str) -> None:
    print_info(message)


def _warning(message: str) -> None:
    print_warning(message)


def _error(message: str) -> None:
    print_error(message)


_LOG = LogSink(debug=_debug, info=_info, success=_debug, warning=_warning, error=_error)
# One attempt plus three retries, the whole backoff ladder of the client.
_QUESTDB_WRITE_RETRIES = 3
# Replaced by tests; None and time.sleep are the client's defaults.
_WRITE_TRANSPORT = None
_WRITE_SLEEP = time.sleep

# One server per process: the client caches the version verdict and the table-gate results.
_CLIENT = build_client()


def send_to_questdb(payload: str) -> bool:
    """Write the batch; False on an outage. Retries are safe because the table passed the dedup gate.

    Raises:
        MetricsRejectedError: The server rejected the data for good.
        MetricsConfigError: Credentials or endpoint are wrong.
    """
    try:
        with RaisingQuestDBClient(_CLIENT.config, transport=_WRITE_TRANSPORT, sleep=_WRITE_SLEEP) as client:
            client.write(payload, retries=_QUESTDB_WRITE_RETRIES)
    except QuestDBConfigError as e:
        raise MetricsConfigError(f"QuestDB write rejected: {e}") from e
    except QuestDBWriteError as e:
        message = f"QuestDB API error: {e.status_code} - {e.body[:300]}"
        if e.status_code in _REJECTED_STATUSES:
            raise MetricsRejectedError(message) from e
        if e.transient:
            print_error(message)
            return False
        raise MetricsConfigError(message) from e
    except (httpx2.HTTPError, QuestDBInterruptedError) as e:
        print_error(f"Connection error to QuestDB: {type(e).__name__}: {e}")
        return False
    return True


# Spool bounds are derived, not configured: a long outage must not fill the data volume.
_OUTBOX_MAX_AGE_DAYS = 30
_OUTBOX_MIN_ROWS = 10_000
_OUTBOX_MAX_ROWS = 500_000
_OUTBOX_DISK_SHARE = 0.02
_OUTBOX_BUDGET_BYTES = 128 * 1024 * 1024
_OUTBOX_DEFAULT_POINT_BYTES = 400


def outbox_limits() -> tuple[int, int]:
    """Return `(max_rows, max_age_days)` of the metrics spool.

    The age is 30 days, but never longer than the QuestDB retention, since older points would
    expire on arrival. The row bound is a share of the free space of the data volume (capped),
    divided by the measured size of a spooled point and kept within a sane range.
    """
    max_age_days = _OUTBOX_MAX_AGE_DAYS
    if METRICS_BACKEND == "questdb" and QUESTDB_TTL_DAYS is not None:
        max_age_days = max(1, min(max_age_days, QUESTDB_TTL_DAYS))
    try:
        free = shutil.disk_usage(DB_PATH.parent).free
    except OSError:
        free = 0
    budget = min(free * _OUTBOX_DISK_SHARE, _OUTBOX_BUDGET_BYTES)
    point_bytes = average_metric_point_bytes() or _OUTBOX_DEFAULT_POINT_BYTES
    max_rows = max(_OUTBOX_MIN_ROWS, min(_OUTBOX_MAX_ROWS, int(budget // point_bytes)))
    return max_rows, max_age_days


class WriteStatus(IntEnum):
    """Outcome of a bare write; the int values keep `if write_points(...)` meaningful.

    "Data written" and "database correctly configured" are separate facts: a
    failed TTL after an accepted batch is WRITTEN_TTL_FAILED, never NOT_WRITTEN,
    so the delivered rows are not sent again for a DDL failure.
    """

    NOT_WRITTEN = 0
    OK = 1
    WRITTEN_TTL_FAILED = 2


def write_points(lines: list[str], *, quiet: bool = False) -> WriteStatus:
    """Send all points in one request to the configured backend.

    Truthy when there is nothing to send or the backend accepted the batch.
    For QuestDB the version and table gates (`ensure_questdb_version`,
    `ensure_questdb_table`) run first and raise MetricsGateError without writing
    anything when the server is older than QuestDB 10 or dedup cannot be verified.
    Callers that must not lose the points use `flush_points()`, which persists
    them first; this function is the bare write.
    """
    if not lines:
        return WriteStatus.OK
    payload = "\n".join(lines)
    status = WriteStatus.OK
    if METRICS_BACKEND == "questdb":
        if not ensure_questdb_version():
            raise MetricsGateError(f"QuestDB version check failed; {len(lines)} point(s) were not written")
        if not ensure_questdb_table(QUESTDB_TABLE, DEDUP_KEYS):
            raise MetricsGateError(
                f"QuestDB dedup on {QUESTDB_TABLE!r} could not be verified; {len(lines)} point(s) were not written. "
                "See the duplicate cleanup runbook in docs/reference/metrics-backends.md"
            )
        if not send_to_questdb(payload):
            return WriteStatus.NOT_WRITTEN
        if not apply_questdb_retention(QUESTDB_TABLE):
            status = WriteStatus.WRITTEN_TTL_FAILED
    elif METRICS_BACKEND == "influxdb2":
        if not send_to_influxdb(payload):
            return WriteStatus.NOT_WRITTEN
    else:
        return WriteStatus.OK
    (print_debug if quiet else print_config_info)(f"Wrote {len(lines)} report point(s) to {METRICS_BACKEND}")
    return status


class MetricsError(RuntimeError):
    """Base of the metrics failures that must fail the run (exit 1)."""


class MetricsGateError(MetricsError):
    """The QuestDB gate failed before writing any points."""


class MetricsTtlError(MetricsError):
    """The batch was written and acknowledged, but QuestDB retention or rollup setup failed."""


class MetricsRejectedError(MetricsError):
    """The backend can never store these points; they are discarded."""


class MetricsConfigError(MetricsError):
    """The backend refused the write for its configuration; spooled points stay queued."""


class MetricsLostError(MetricsError):
    """Points were neither persisted to the outbox nor accepted by the backend."""


class MetricsOutboxError(MetricsError):
    """The durable outbox could not be read, so its points were not sent."""


class MetricsPrunedError(MetricsLostError):
    """Undelivered points were dropped from the outbox by its row or age bound."""


def flush_points(lines: list[str] | None = None) -> bool:
    """Persist *lines*, then send everything the backend has not acknowledged.

    The durable path for report points. New points are spooled before network
    access when the SQLite write succeeds. If that spool write fails, a direct
    backend write is attempted once. Spooled rows are deleted only after the
    backend acknowledges their batch; pending rows are read in bounded batches.

    Replaying is deliberately not selective within a batch: each point carries
    its timestamp and dedup keys, so a failed batch can be resent as a unit
    without tracking which individual point of a batch failed.

    Returns True when metrics are disabled, nothing was pending, or the backend
    acknowledged the sent batch (rows beyond the batch limit may remain spooled).
    Permanently rejected data is discarded and raises MetricsRejectedError; a configuration
    error raises MetricsConfigError and keeps the rows.

    A False return means the points are still spooled, not lost — the caller
    decides whether a deferred batch is worth failing the run for. Raises
    MetricsLostError when the spool failed and the direct write failed too:
    nothing durable exists, and MetricsPrunedError when the bounds dropped
    undelivered rows. Either is raised only after the remaining rows were
    flushed, once per run however many losses it saw.

    Two further failures are distinct from an outage and from loss. A failed
    QuestDB dedup gate raises MetricsGateError before anything is written: the
    outbox is untouched, because writing without verified dedup would store
    points that later replays duplicate. A failed TTL after an acknowledged
    batch raises MetricsTtlError once the delivered rows were deleted; they are
    never resent for that reason.
    """
    if not METRICS_ENABLED:
        return True

    # Persist first: from here on a crash or a dead backend costs a retry, not
    # the data. A spool failure is the one case that can still lose points, so it
    # is reported and the run continues with the bare write as a last attempt.
    spooled = spool_metric_points(lines or [])

    # Bound the spool before reading it, so a long outage cannot grow the
    # database without limit.
    max_rows, max_age_days = outbox_limits()
    pruned = prune_metric_outbox(max_rows, max_age_days)
    try:
        status = _send_spooled(lines, spooled)
    except MetricsError as e:
        if pruned:
            raise type(e)(f"{e}; {pruned} undelivered point(s) were also dropped from the outbox") from e
        raise
    ok = bool(status)
    if pruned:
        # Pruned rows were never acknowledged by the backend, so they are lost.
        raise MetricsPrunedError(
            f"{pruned} undelivered metrics point(s) were dropped from the outbox "
            f"(limits: {max_rows} rows, {max_age_days} days)"
        )
    if status == WriteStatus.WRITTEN_TTL_FAILED:
        raise MetricsTtlError(
            f"QuestDB retention (TTL {QUESTDB_TTL!r}, downsampling {QUESTDB_DOWNSAMPLING or 'off'!r}) could not "
            f"be applied to {QUESTDB_TABLE!r}; the points were written and are not sent again"
        )
    return ok


def _send_spooled(lines: list[str] | None, spooled: bool) -> WriteStatus:
    """Send the spooled rows (or the bare lines when spooling failed)."""
    if not spooled:
        try:
            status = write_points(lines or [])
        except MetricsRejectedError:
            raise
        except (MetricsGateError, MetricsConfigError) as e:
            # Not spooled and not written: the gate failure is a real loss here.
            raise MetricsLostError(
                f"{len(lines or [])} metrics point(s) could neither be spooled nor written: {e}"
            ) from e
        if status:
            return status
        raise MetricsLostError(f"{len(lines or [])} metrics point(s) could neither be spooled nor written")

    try:
        pending = load_metric_points(_FLUSH_BATCH_LIMIT)
    except OutboxError as e:
        raise MetricsOutboxError(f"Could not read the metrics outbox; points remain queued: {e}") from e
    if not pending:
        return WriteStatus.OK

    ids = [row_id for row_id, _ in pending]
    # Gate and configuration errors propagate from here with every row still in the outbox.
    try:
        status = write_points([line for _, line in pending])
    except MetricsRejectedError as e:
        ack_metric_points(max(ids))
        raise MetricsRejectedError(f"{e}; {len(pending)} metrics point(s) discarded") from e
    if not status:
        print_warning(
            f"{len(pending)} metrics point(s) stay in the outbox and will be retried on the next run (nothing lost)",
        )
        return WriteStatus.NOT_WRITTEN

    ack_metric_points(max(ids))
    try:
        remaining = count_metric_points()
    except OutboxError as e:
        raise MetricsOutboxError(f"Could not count the remaining metrics outbox rows: {e}") from e
    if remaining:
        print_config_info(f"{remaining} spooled metrics point(s) left for the next run")
    return status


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


_RETENTION = RetentionEngine(_execute_retention, state_table="_crowdsec_reporter_retention")


def apply_questdb_retention(table: str) -> bool:
    """Apply retention after the successful write and report whether it failed."""
    profile = QUESTDB_DOWNSAMPLING
    raw_days, interval = QUESTDB_DOWNSAMPLING_PROFILES.get(profile, (0, ""))
    full_days = QUESTDB_TTL_DAYS or 0
    rollups = (report_rollup(table, interval),) if profile else ()
    policy = RetentionPolicy(table, rollups=rollups, raw_days=raw_days, full_days=full_days, view_days=full_days)
    return _RETENTION.run(policy).status is not RetentionStatus.FAILED


def report_rollup(table: str, interval: str) -> Rollup:
    """Keep the reporting dimensions without one series per alert or IP."""
    return Rollup(
        table,
        interval,
        dimensions=("host", "country", "scenario", "status"),
        aggregates=(
            ("reports_count", "count", ""),
            ("processing_time_avg", "avg", "processing_time"),
            ("processing_time_max", "max", "processing_time"),
        ),
    )
