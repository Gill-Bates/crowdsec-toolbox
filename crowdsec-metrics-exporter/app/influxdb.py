#!/usr/bin/env python3
#
# crowdsec-metrics-exporter/app/influxdb.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""
InfluxDB integration: line protocol formatting and writes to InfluxDB 2.x.
"""

import math
import re
from datetime import UTC, datetime

from gillbates_influxdb_client import (
    NO_RETRY,
    InfluxDBClient,
    InfluxDBConfig,
    InfluxDBError,
    InfluxDBUnavailableError,
    escape_measurement,
    escape_string_field,
    escape_tag,
    hardened_tls_context,
)
from gillbates_questdb_client import (
    escape_questdb_measurement,
    escape_questdb_string_field,
    escape_questdb_tag_value,
)

from .config import (
    INFLUXDB_BUCKET,
    INFLUXDB_CIPHERS,
    INFLUXDB_ORGANIZATION,
    INFLUXDB_PORT,
    INFLUXDB_TOKEN,
    INFLUXDB_URL,
    INFLUXDB_USE_HTTPS,
    INFLUXDB_VALIDATE_CERTIFICATE,
    RUN_INTERVAL_SECONDS,
)
from .derived import write_timeout_seconds
from .logger import print_error, print_info, print_success, print_warning

_INT64_MIN = -(2**63)
_INT64_MAX = 2**63 - 1

# The InfluxDB helpers turn these into spaces; QuestDB values must keep matching the stored ones.
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


def line_escapers(*, questdb: bool) -> tuple:
    """Return the measurement, tag and string-field escapers of the backend."""
    if not questdb:
        return escape_measurement, escape_tag, escape_string_field

    def cleaned(escape):
        return lambda value: escape(_CONTROL_CHARS.sub(" ", str(value)))

    return (
        cleaned(escape_questdb_measurement),
        cleaned(escape_questdb_tag_value),
        cleaned(escape_questdb_string_field),
    )


def parse_timestamp_ns(*candidates: object) -> int | None:
    """Return the first parseable ISO-8601 candidate as UTC nanoseconds, or None.

    Naive values count as UTC. The current time is never substituted: it could not
    deduplicate against earlier runs.
    """
    for candidate in candidates:
        value = str(candidate or "").strip()
        if not value:
            continue
        try:
            parsed = datetime.fromisoformat(value)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            # Float rounding is kept: stored points carry these values, a changed one would not dedup.
            nanoseconds = int(parsed.timestamp() * 1e9)
        except ValueError, OverflowError:
            continue
        # Years outside roughly 1678-2262 do not fit the signed 64-bit nanosecond range.
        if _INT64_MIN <= nanoseconds <= _INT64_MAX:
            return nanoseconds
    return None


def _coordinate(value: object, limit: float) -> float | None:
    """Return a finite coordinate within +/-limit, or None when it is unknown or invalid.

    An unknown coordinate is omitted instead of replaced by 0.0, which would be a real
    point in the Gulf of Guinea; `nan`/`inf` are not valid line protocol numbers.
    """
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except TypeError, ValueError, OverflowError:
        return None
    return number if math.isfinite(number) and abs(number) <= limit else None


def format_influxdb_line_protocol(
    alert: dict, hostname: str, *, host: str | None = None, questdb: bool = False
) -> str | None:
    """Convert a CrowdSec alert into one InfluxDB line protocol line.

    Returns None (after a warning) when `start_at` is missing or unparsable, the
    alert id is unusable, or a value cannot be escaped (InfluxDB only: a backslash
    before a separator): the current time would defeat deduplication, so the caller skips
    the alert and rates the run as failed. Missing or invalid coordinates are left out of
    the point; the other fields are still written.

    Args:
        alert: Alert dictionary from CrowdSec
        hostname: Used as the measurement name
        host: Optional source host tag, used to separate QuestDB instances
        questdb: Escape for QuestDB, which stores backslashes that InfluxDB cannot
    """
    measurement_of, tag_of, string_of = line_escapers(questdb=questdb)
    try:
        measurement = measurement_of(hostname or "")

        tags = {
            "ip_address": tag_of(alert.get("ip_address") or ""),
            "as_name": tag_of(alert.get("as_name") or "") or "unknown",
            "as_number": tag_of(str(alert.get("as_number") or 0)),
            "country": tag_of(alert.get("country") or ""),
            "scenario": tag_of(alert.get("scenario") or ""),
        }
        if host:
            tags["host"] = tag_of(host)

        events_count = alert.get("events_count", 0)
        fields = {
            # A non-integer would make the whole batch invalid; omit the field instead.
            "events_count": events_count
            if isinstance(events_count, int) and not isinstance(events_count, bool)
            else None,
            "latitude": _coordinate(alert.get("latitude"), 90.0),
            "longitude": _coordinate(alert.get("longitude"), 180.0),
            "message": string_of(alert.get("message") or ""),
            "abuse_email": string_of(alert.get("abuse_email") or ""),
            "alert_id": int(alert.get("alert_id", 0)),
        }

    except (ValueError, TypeError) as e:
        # A backslash before a separator or a non-numeric alert_id cannot be stored; sending it would break the batch.
        print_warning(f"Skipping alert {alert.get('alert_id')!r}: {e}")
        return None
    timestamp = parse_timestamp_ns(alert.get("start_at"))
    if timestamp is None:
        print_warning(f"Skipping alert {alert.get('alert_id')!r}: no parseable start_at")
        return None

    tags_str = ",".join([f"{k}={v}" for k, v in tags.items() if v])
    fields_str = ",".join([f"{k}={v}" for k, v in fields.items() if v is not None])

    # The comma before tags_str is only valid when there is at least one tag.
    # as_name always falls back to "unknown", so tags_str is never empty today,
    # but this must not silently emit invalid line protocol if that changes.
    prefix = f"{measurement},{tags_str}" if tags_str else measurement
    return f"{prefix} {fields_str} {timestamp}"


def _build_config(payload_bytes: int = 0) -> InfluxDBConfig:
    """Build the client settings; HTTPS uses the hardened TLS context (TLS 1.2-1.3, configured ciphers)."""
    context = (
        hardened_tls_context(ciphers=INFLUXDB_CIPHERS, verify=INFLUXDB_VALIDATE_CERTIFICATE)
        if INFLUXDB_USE_HTTPS
        else None
    )
    return InfluxDBConfig(
        host=INFLUXDB_URL,
        port=INFLUXDB_PORT,
        https=INFLUXDB_USE_HTTPS,
        token=INFLUXDB_TOKEN,
        organization=INFLUXDB_ORGANIZATION,
        bucket=INFLUXDB_BUCKET,
        ssl_context=context,
        timeout=write_timeout_seconds(payload_bytes, RUN_INTERVAL_SECONDS),
        # Deliberate: plain HTTP or an unverified certificate only warns (main.warn_insecure_transport).
        allow_insecure=True,
    )


def send_to_influxdb(line_protocol_data: str) -> bool:
    """Send line protocol data to the InfluxDB 2.x write API (hardened TLS over HTTPS).

    Every line carries its timestamp, so a repeated write is idempotent. A single attempt per
    batch (no retries): the next scheduled run resends everything.
    Returns True when the server confirmed every batch with HTTP 204, False on any failure.
    """
    protocol = "https" if INFLUXDB_USE_HTTPS else "http"
    url = f"{protocol}://{INFLUXDB_URL}:{INFLUXDB_PORT}/api/v2/write"
    try:
        config = _build_config(len(line_protocol_data.encode()))
        print_info(f"Writing data to InfluxDB at {url}" + (" with hardened TLS" if INFLUXDB_USE_HTTPS else ""))
        with InfluxDBClient(config, retry=NO_RETRY) as client:
            client.write(line_protocol_data)
        print_success("Wrote data to InfluxDB")
        return True
    except InfluxDBUnavailableError as e:
        if e.status_code is not None:
            print_error(f"InfluxDB API error: {e.status_code} - {e.body[:300]}")
        elif e.caused_by_tls:
            print_error(f"SSL/TLS error: {e}")
        else:
            print_error(f"Connection error to InfluxDB: {e}")
    except InfluxDBError as e:
        print_error(f"InfluxDB API error: {e.status_code} - {e.body[:300]}")
    except ValueError as e:
        print_error(f"Invalid InfluxDB write configuration: {e}")
    except Exception as e:
        # Last resort: an unexpected error fails the write instead of crashing the run.
        print_error(f"Unexpected error sending to InfluxDB: {e}")
    return False
