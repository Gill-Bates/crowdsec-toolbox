#!/usr/bin/env python3
#
# crowdsec-metrics-exporter/app/derived.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""
Runtime values derived from observable facts instead of operator settings.

Every function is pure: it turns observable facts (the run interval, the payload size, the
retention that is already configured) into a value inside a safety range. The ranges are a net
under the derivation, not the rule.
"""

import math
from collections.abc import Mapping
from urllib.parse import urlsplit

DEFAULT_INTERVAL_SECONDS = 60
MAX_JITTER_SECONDS = 300

# Timeout ladder: start at the LAPI client's own default and double after each timeout.
_FIRST_TIMEOUT_SECONDS = 10.0
_MIN_TIMEOUT_CAP_SECONDS = 30.0
_MAX_TIMEOUT_CAP_SECONDS = 300.0
# Slowest sustained upload a write may be assumed to have before its timeout grows with the payload.
_ASSUMED_UPLOAD_BYTES_PER_SECOND = 128 * 1024

_EVENTS_MIN_WINDOW_SECONDS = 600
_EVENTS_ONE_SHOT_MIN_WINDOW_SECONDS = 3600
_EVENTS_MAX_WINDOW_SECONDS = 30 * 86400
_EVENTS_RESERVE_SECONDS = 300


def schedule_interval_seconds(environ: Mapping[str, str]) -> int:
    """Return the declared run interval; unusable values fall back because the entrypoint validates them."""
    hours = environ.get("RUN_EVERY_HOUR", "").strip()
    raw, factor = (hours, 3600) if hours else (environ.get("RUN_INTERVAL", "").strip(), 1)
    try:
        value = int(raw) * factor
    except ValueError:
        return DEFAULT_INTERVAL_SECONDS
    return value if value > 0 else DEFAULT_INTERVAL_SECONDS


def max_jitter_seconds(interval_seconds: int) -> int:
    """Return the run jitter: a tenth of the interval, capped; the entrypoint applies the same rule."""
    return min(interval_seconds // 10, MAX_JITTER_SECONDS)


def timeout_cap_seconds(interval_seconds: int) -> float:
    """Return the longest single-request timeout: half the interval, so one hung call cannot eat the next slot.

    Each rung of `lapi_timeouts` gets up to 3 attempts in the LAPI client, so a LAPI that never answers
    can hold a run for three times the sum of all rungs (six times this cap or more) plus backoff;
    the entrypoint then skips the missed slots.
    """
    return min(max(interval_seconds / 2, _MIN_TIMEOUT_CAP_SECONDS), _MAX_TIMEOUT_CAP_SECONDS)


def lapi_timeouts(interval_seconds: int) -> tuple[float, ...]:
    """Return the request timeouts to try in order; each one is used only after the previous one timed out.

    The rungs add up to two to three times the last one, and the LAPI client makes up to 3 attempts
    per rung, so the worst case of one LAPI operation is far above the cap of a single request.
    """
    cap = timeout_cap_seconds(interval_seconds)
    ladder = []
    timeout = _FIRST_TIMEOUT_SECONDS
    while timeout < cap:
        ladder.append(timeout)
        timeout *= 2
    ladder.append(cap)
    return tuple(ladder)


def write_timeout_seconds(payload_bytes: int, interval_seconds: int) -> float:
    """Return the write timeout: a base plus the time the payload needs at the assumed upload rate, capped."""
    needed = _FIRST_TIMEOUT_SECONDS + max(payload_bytes, 0) / _ASSUMED_UPLOAD_BYTES_PER_SECOND
    return min(needed, timeout_cap_seconds(interval_seconds))


def events_window(interval_seconds: int, *, one_shot: bool, ttl_days: int | None) -> str:
    """Return the LAPI `since` window of the event export.

    The window covers two runs plus jitter and a reserve, because every run resends it and the
    backend deduplicates. Events older than the configured QuestDB retention would be dropped
    again, so that retention caps it, but never below the floor.
    """
    covered = 2 * (interval_seconds + max_jitter_seconds(interval_seconds)) + _EVENTS_RESERVE_SECONDS
    floor = _EVENTS_ONE_SHOT_MIN_WINDOW_SECONDS if one_shot else _EVENTS_MIN_WINDOW_SECONDS
    seconds = min(max(covered, floor), _EVENTS_MAX_WINDOW_SECONDS)
    if ttl_days:
        seconds = min(seconds, max(ttl_days * 86400, floor))
    return format_lapi_duration(seconds)


def format_lapi_duration(seconds: int) -> str:
    """Format seconds as a LAPI duration (`2h`, `1d`), rounded up to the next whole minute."""
    minutes = math.ceil(seconds / 60)
    if minutes % 1440 == 0:
        return f"{minutes // 1440}d"
    if minutes % 60 == 0:
        return f"{minutes // 60}h"
    return f"{minutes}m"


def split_endpoint(name: str, raw: str) -> tuple[str, int | None, bool] | None:
    """Split an `http(s)://host[:port]` value into host, port and TLS flag.

    Returns None for a value without a scheme. Raises ValueError, naming `name`, for another scheme,
    a path, a query, a fragment or credentials. The port is None when the URL carries none.
    """
    if "://" not in raw:
        return None
    try:
        parts = urlsplit(raw)
    except ValueError:
        raise ValueError(f"{name} is not a valid URL, got {raw!r}") from None
    if parts.scheme not in {"http", "https"}:
        raise ValueError(f"{name} must start with http:// or https://, got {raw!r}")
    if parts.path not in {"", "/"} or parts.query or parts.fragment or "@" in parts.netloc:
        raise ValueError(f"{name} must be a plain scheme://host[:port] value without path, query or credentials")
    try:
        port = parts.port
    except ValueError:
        raise ValueError(f"{name} has an invalid port, got {raw!r}") from None
    if port is not None and port < 1:
        raise ValueError(f"{name} has an invalid port, got {raw!r}")
    host = parts.hostname
    if not host:
        raise ValueError(f"{name} has no host name, got {raw!r}")
    if any(ch.isspace() or not ch.isprintable() for ch in host):
        raise ValueError(f"{name} must not contain whitespace or control characters, got {raw!r}")
    if ":" in host:
        host = f"[{host}]"
    return host, port, parts.scheme == "https"
