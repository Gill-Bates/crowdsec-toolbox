#!/usr/bin/env python3
#
# crowdsec-abuse-reporter/app/adaptive.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Runtime derivation of the values that used to be operator settings.

Every function maps observed facts (run interval, measured latency, server pushback) to a value
and clamps it to a safety range; the range is a net, the observation is the rule.
"""

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

DEFAULT_RUN_INTERVAL_SECONDS = 21600
# Period of the metrics snapshot loop; docker/entrypoint.sh sets the same value.
METRICS_SNAPSHOT_SECONDS = 60

LAPI_PROBE_TIMEOUT = 30.0
_LAPI_TIMEOUT_RANGE = (10.0, 120.0)
_LAPI_TIMEOUT_RTT_FACTOR = 10.0

_DETAIL_BUDGET_SHARE = 0.25
_DETAIL_COST_RTT_FACTOR = 4.0
_DETAIL_RTT_FLOOR = 0.02
_DETAIL_LIMIT_RANGE = (100, 10_000)

_AUTOWHITELIST_SHARE = 1 / 6
_AUTOWHITELIST_RANGE = (300, 3600)

_SEND_OPS_PER_ATTEMPT = 4
_REAP_SAFETY_FACTOR = 2
_REAP_MIN_MINUTES = 10

_PACE_SHARE = 0.5
_PACE_LATENCY_FACTOR = 3.0
_PACE_BASE_RANGE = (1.0, 30.0)
_PACE_MAX_DELAY = 300.0
_PACE_MAX_PENALTY = 32.0
_PACE_EMA_ALPHA = 0.3

_DEFAULT_RETENTION_DAYS = 365
_RETENTION_RANGE = (30, 3650)


def _clamp[T: (int, float)](value: T, bounds: tuple[T, T]) -> T:
    return max(bounds[0], min(value, bounds[1]))


def run_interval_seconds(environ: Mapping[str, str]) -> int:
    """Return the scheduled run interval from the entrypoint's own variables, or the image default.

    The entrypoint validates these strictly; here an unusable value only falls back.
    """
    for name, factor in (("RUN_EVERY_HOUR", 3600), ("RUN_INTERVAL", 1)):
        raw = environ.get(name, "").strip()
        if raw.isascii() and raw.isdecimal() and int(raw) > 0:
            return int(raw) * factor
    return DEFAULT_RUN_INTERVAL_SECONDS


def lapi_timeout(rtt_seconds: float | None) -> float:
    """Per-request LAPI timeout: a multiple of the measured login round trip, within bounds."""
    if rtt_seconds is None or not math.isfinite(rtt_seconds) or rtt_seconds < 0:
        return LAPI_PROBE_TIMEOUT
    return _clamp(rtt_seconds * _LAPI_TIMEOUT_RTT_FACTOR, _LAPI_TIMEOUT_RANGE)


def detail_limit(interval_seconds: float, rtt_seconds: float) -> int:
    """Cap on per-alert detail requests so they take a fraction of the run interval."""
    cost = max(rtt_seconds, _DETAIL_RTT_FLOOR) * _DETAIL_COST_RTT_FACTOR
    return _clamp(int(interval_seconds * _DETAIL_BUDGET_SHARE / cost), _DETAIL_LIMIT_RANGE)


def autowhitelist_interval(interval_seconds: float) -> int:
    """Re-check period of the own public IP, scaled to the run interval."""
    return _clamp(int(interval_seconds * _AUTOWHITELIST_SHARE), _AUTOWHITELIST_RANGE)


def worst_case_send_seconds(
    *, timeout: float, max_retries: int, retry_delay: float, backoff: float, max_delay: float
) -> float:
    """Longest time one send can take: every attempt at its socket timeouts plus all backoff waits."""
    waits = sum(min(retry_delay * backoff**i, max_delay) for i in range(max(0, max_retries - 1)))
    return max_retries * _SEND_OPS_PER_ATTEMPT * timeout + waits


def pending_reap_minutes(worst_send_seconds: float) -> int:
    """Age after which a `pending` claim belongs to a dead run: a safety multiple of the longest possible send."""
    return max(_REAP_MIN_MINUTES, math.ceil(worst_send_seconds * _REAP_SAFETY_FACTOR / 60))


def retention_days(configured: int | None, ttl_days: int | None) -> int:
    """Row retention: an explicit operator value wins (0 disables), else the metrics TTL, else a year."""
    if configured is not None:
        return configured
    if ttl_days is None:
        return _DEFAULT_RETENTION_DAYS
    return _clamp(ttl_days, _RETENTION_RANGE)


@dataclass
class MailPacer:
    """Spacing between mails, derived from send latency, server pushback and the run budget.

    The base delay follows the server's observed latency, a failed send doubles a penalty that
    successes halve again, and the whole run may use only a share of the run interval.
    """

    interval_seconds: float
    latency: float | None = field(default=None, init=False)
    penalty: float = field(default=1.0, init=False)

    def record(self, *, latency_seconds: float, pushed_back: bool) -> None:
        """Feed one finished send: its duration and whether the server refused or deferred it."""
        if self.latency is None:
            self.latency = latency_seconds
        else:
            self.latency += _PACE_EMA_ALPHA * (latency_seconds - self.latency)
        self.penalty = min(self.penalty * 2, _PACE_MAX_PENALTY) if pushed_back else max(self.penalty / 2, 1.0)

    def delay(self, *, remaining: int, elapsed_seconds: float) -> float:
        """Seconds to wait before the next send; zero when the run budget is used up."""
        if remaining <= 0:
            return 0.0
        base = _clamp(self.latency * _PACE_LATENCY_FACTOR, _PACE_BASE_RANGE) if self.latency else _PACE_BASE_RANGE[0]
        wanted = min(base * self.penalty, _PACE_MAX_DELAY)
        affordable = (self.interval_seconds * _PACE_SHARE - elapsed_seconds) / remaining
        return max(0.0, min(wanted, affordable))


@dataclass(frozen=True)
class Endpoint:
    """Backend address derived from one URL setting."""

    host: str
    port: int
    https: bool


_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


def parse_endpoint(
    raw: str,
    *,
    default_https: bool,
    http_port: int,
    https_port: int,
    legacy_port: int | None = None,
    legacy_https: bool | None = None,
) -> Endpoint:
    """Derive host, port and scheme from `[scheme://]host[:port][/path]`.

    The URL wins. Where it leaves a part open, a still-set legacy `*_PORT` / `*_USE_HTTPS` value
    fills it, and only then the scheme default applies. A path is ignored; credentials, a query or a
    fragment are rejected.

    Raises:
        ValueError: The URL has an unsupported scheme, no host, or an invalid port.
    """
    text = raw.strip()
    parsed = urlsplit(text if _SCHEME_RE.match(text) else f"//{text}")
    if "@" in parsed.netloc or parsed.query or parsed.fragment:
        raise ValueError("credentials, query and fragment are not allowed")
    scheme = parsed.scheme.lower()
    if scheme not in {"", "http", "https"}:
        raise ValueError(f"unsupported scheme {scheme!r}, expected http or https")
    host = parsed.hostname or ""
    if not host:
        raise ValueError("no host")
    if any(ch.isspace() or not ch.isprintable() for ch in host):
        raise ValueError("host contains whitespace or control characters")
    https = scheme == "https" if scheme else (default_https if legacy_https is None else legacy_https)
    try:
        port = parsed.port
    except ValueError as e:
        raise ValueError(f"invalid port: {e}") from e
    if port is None:
        port = legacy_port if legacy_port is not None else (https_port if https else http_port)
    if not 1 <= port <= 65_535:
        raise ValueError(f"port {port} out of range")
    return Endpoint(host=f"[{host}]" if ":" in host else host, port=port, https=https)
