#!/usr/bin/env python3
#
# crowdsec-metrics-exporter/app/config.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""
Configuration for the CrowdSec metrics exporter.
Reads settings.env and the process environment into module-level constants, with defaults.
"""

import ipaddress
import os
import re
from pathlib import Path

from gillbates_questdb_client import DownsamplingProfile, parse_ttl, ttl_days

from .boot_log import LOG, LOG_SOURCE
from .derived import (
    events_window,
    lapi_timeouts,
    schedule_interval_seconds,
    split_endpoint,
    timeout_cap_seconds,
)

BASE_DIR = Path(__file__).resolve().parent.parent


def _exit(message: str) -> SystemExit:
    """Log a config error in the shared layout and return the exit that aborts startup."""
    LOG.print_log("ERROR", "ERROR", message)
    return SystemExit(1)


def _env_bool(name: str, default: bool) -> bool:
    """Read an explicit true/false setting, rejecting values that could weaken security silently."""
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    value = raw.strip().lower()
    if value == "true":
        return True
    if value == "false":
        return False
    raise _exit(f"Config Error: {name} must be 'true' or 'false', got {raw!r}")


def _env_int(name: str, default: int, *, minimum: int, maximum: int | None = None) -> int:
    """Read an integer setting; a set but unusable value aborts startup instead of falling back."""
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError:
        value = None
    if value is None or value < minimum or (maximum is not None and value > maximum):
        bound = f"between {minimum} and {maximum}" if maximum is not None else f"at least {minimum}"
        raise _exit(f"Config Error: {name} must be an integer {bound}, got {raw!r}")
    return value


def _parse_env_line(line: str) -> tuple[str, str] | None:
    """Parse a single KEY=VALUE line, dotenv-style.

    Returns None for blank lines, comments, and lines without a valid KEY.
    Supports an optional leading 'export ' prefix and strips a single layer of
    matching single or double quotes from the value. Unquoted values have
    surrounding whitespace stripped.
    """
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None

    if stripped.startswith("export "):
        stripped = stripped[len("export ") :].lstrip()

    if "=" not in stripped:
        return None

    key, _, value = stripped.partition("=")
    key = key.strip()
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
        return None

    value = value.strip()
    # A quoted value may be followed by whitespace and a '#' comment; a '#' inside the quotes is data.
    quoted = re.fullmatch(r"([\"'])(.*?)\1(?:\s+#.*)?", value)
    if quoted:
        value = quoted.group(2)
    else:
        # Unquoted values: dotenv semantics treat whitespace followed by '#'
        # as the start of an inline comment. A '#' directly abutting the
        # preceding character is kept as part of the value.
        match = re.search(r"\s#", value)
        if match:
            value = value[: match.start()].strip()

    return key, value


def load_settings_env(path: Path, *, override: bool) -> None:
    """Load KEY=VALUE pairs from an env file into os.environ.

    A missing file is not an error. This exporter loads with override=True,
    so settings.env always wins over the ambient environment.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return

    for line in text.splitlines():
        parsed = _parse_env_line(line)
        if parsed is None:
            continue
        key, value = parsed
        if override or key not in os.environ:
            os.environ[key] = value


load_settings_env(BASE_DIR / "settings.env", override=True)


RUN_ONCE = os.getenv("RUN_ONCE", "").strip().lower() == "true"
RUN_INTERVAL_SECONDS = schedule_interval_seconds(os.environ)
# Request timeouts follow the schedule; the LAPI client tries them in order after a timeout.
CROWDSEC_LAPI_TIMEOUTS = lapi_timeouts(RUN_INTERVAL_SECONDS)
REQUEST_TIMEOUT_CAP = timeout_cap_seconds(RUN_INTERVAL_SECONDS)

HOSTNAME_OVERRIDE = os.getenv("HOSTNAME_OVERRIDE", "")

# Console log level: DEBUG, INFO (default), WARNING or ERROR. DEBUG additionally
# surfaces the line-protocol sample lines.
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").strip().upper()
if LOG_LEVEL not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
    raise _exit(f"Config Error: LOG_LEVEL must be DEBUG, INFO, WARNING or ERROR, got {LOG_LEVEL!r}")

# Metrics backend selection: "influxdb2" (default) or "questdb"
METRICS_BACKEND = os.getenv("METRICS_BACKEND", "influxdb2").strip().lower()
if METRICS_BACKEND not in {"influxdb2", "questdb"}:
    raise _exit(f"Config Error: METRICS_BACKEND must be 'influxdb2' or 'questdb', got {METRICS_BACKEND!r}")

# CrowdSec Local API (LAPI) configuration
#
# The exporter talks to the LAPI over HTTP as a registered machine, the same way
# crowdsec-abuse-reporter does. It deliberately does *not* shell out to `cscli`
# through the Docker socket: socket access is equivalent to root on the
# host, while these credentials are only valid against the LAPI.
CROWDSEC_LAPI_URL = os.getenv("CROWDSEC_LAPI_URL", "").strip()
CROWDSEC_LAPI_MACHINE_ID = os.getenv("CROWDSEC_LAPI_MACHINE_ID", "").strip()
CROWDSEC_LAPI_PASSWORD = os.getenv("CROWDSEC_LAPI_PASSWORD", "")
if any(ch in CROWDSEC_LAPI_PASSWORD for ch in "\r\n\x00"):
    raise _exit("Config Error: CROWDSEC_LAPI_PASSWORD contains invalid control characters (CR/LF/NUL)")

# Fallback for direct host runs: CrowdSec's own watcher credentials file, used
# when the URL, machine ID or password is not supplied via the environment.
# An empty value uses the default: Path("") would point at the working directory.
CROWDSEC_LAPI_CREDENTIALS_PATH = (
    os.getenv("CROWDSEC_LAPI_CREDENTIALS_PATH", "").strip() or "/etc/crowdsec/local_api_credentials.yaml"
)
CROWDSEC_LAPI_VALIDATE_CERTIFICATE = _env_bool("CROWDSEC_LAPI_VALIDATE_CERTIFICATE", True)


def _require_bare_host(name: str, raw: str) -> str:
    """Return raw as a bare host name, aborting on scheme, port or path.

    `influxdb.py` and `questdb.py` assemble the endpoint
    themselves (`{protocol}://{host}:{port}/...`), so a value like
    "https://host" would produce "https://https://host:443/write" and fail as
    an opaque DNS error. Reject it at startup with a message that names the
    fix instead.
    """
    host = raw.strip().rstrip("/")
    if "://" in host:
        scheme, _, remainder = host.partition("://")
        raise _exit(
            f"Config Error: {name} must be a bare host name without a scheme. "
            f"Use {name}={remainder.split('/')[0]} and control the scheme via "
            f"{name.rsplit('_', 1)[0]}_USE_HTTPS (got {scheme}://...)"
        )
    if "/" in host:
        raise _exit(f"Config Error: {name} must be a host name without a path, got {raw!r}")
    if any(ch in host for ch in "?#@"):
        raise _exit(
            f"Config Error: {name} must be a plain host name without query, fragment or credentials, got {raw!r}"
        )
    # A bracketed IPv6 literal legitimately contains colons; anything else with
    # a colon is a host:port pair that would collide with the separate port
    # setting.
    if host.startswith("["):
        try:
            if not host.endswith("]"):
                raise ValueError(host)
            ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            raise _exit(f"Config Error: {name} has a malformed IPv6 literal, got {raw!r}") from None
    elif ":" in host:
        raise _exit(
            f"Config Error: {name} must not include a port; set {name.rsplit('_', 1)[0]}_PORT instead (got {raw!r})"
        )
    return host


def _resolve_endpoint(prefix: str, *, bare_https: bool, bare_port: int) -> tuple[str, int, bool]:
    """Return host, port and TLS flag of `<prefix>_URL`.

    A `http(s)://host[:port]` value carries all three (the port defaults to the scheme's). A bare
    host keeps the previous behavior: `<prefix>_PORT` and `<prefix>_USE_HTTPS` still apply to it.
    """
    name = f"{prefix}_URL"
    raw = os.getenv(name, "").strip() or "localhost"
    try:
        split = split_endpoint(name, raw)
    except ValueError as e:
        raise _exit(f"Config Error: {e}") from None
    if split is not None:
        host, port, https = split
        return host, port or (443 if https else 80), https
    host = _require_bare_host(name, raw)
    port = _env_int(f"{prefix}_PORT", bare_port, minimum=1, maximum=65535)
    return host, port, _env_bool(f"{prefix}_USE_HTTPS", bare_https)


# InfluxDB configuration
INFLUXDB_URL, INFLUXDB_PORT, INFLUXDB_USE_HTTPS = _resolve_endpoint("INFLUXDB", bare_https=True, bare_port=443)
INFLUXDB_VALIDATE_CERTIFICATE = _env_bool("INFLUXDB_VALIDATE_CERTIFICATE", True)
INFLUXDB_ORGANIZATION = os.getenv("INFLUXDB_ORGANIZATION", "myOrg")
INFLUXDB_BUCKET = os.getenv("INFLUXDB_BUCKET", "crowdsec")

# InfluxDB Security Settings. The TLS version bounds live in
# `gillbates_influxdb_client.hardened_tls_context` (TLS 1.2 to 1.3); only the
# cipher list is configured here.
INFLUXDB_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:DHE+CHACHA20:!aNULL:!MD5:!DSS"

INFLUXDB_TOKEN = os.getenv("INFLUXDB_TOKEN", "")
if METRICS_BACKEND == "influxdb2" and not INFLUXDB_TOKEN:
    raise _exit("Config Error: METRICS_BACKEND=influxdb2 requires INFLUXDB_TOKEN")


# QuestDB configuration (used when METRICS_BACKEND=questdb)
QUESTDB_URL, QUESTDB_PORT, QUESTDB_USE_HTTPS = _resolve_endpoint("QUESTDB", bare_https=False, bare_port=9000)
QUESTDB_VALIDATE_CERTIFICATE = _env_bool("QUESTDB_VALIDATE_CERTIFICATE", True)
QUESTDB_TABLE = os.getenv("QUESTDB_TABLE", "").strip() or "crowdsec"
QUESTDB_TOKEN = os.getenv("QUESTDB_TOKEN", "")
QUESTDB_USERNAME = os.getenv("QUESTDB_USERNAME", "")
QUESTDB_PASSWORD = os.getenv("QUESTDB_PASSWORD", "")

# Retention applied to the QuestDB table after each write (ALTER TABLE ... SET
# TTL). Default 365d; "0" disables.
_QUESTDB_TTL_RAW = os.getenv("QUESTDB_TTL", "365d")
try:
    QUESTDB_TTL = parse_ttl(_QUESTDB_TTL_RAW)
    QUESTDB_TTL_DAYS = ttl_days(_QUESTDB_TTL_RAW)
except ValueError as _e:
    raise _exit(f"Config Error: {_e}") from None


# QuestDB downsampling ------------------------------------------------------
# A profile keeps the full-resolution rows for a short window and moves the
# long-term history into a materialized rollup view, which then carries
# QUESTDB_TTL. The intervals suit ban data: one row per decision, not a
# per-second gauge.
QUESTDB_DOWNSAMPLING_PROFILES: dict[str, DownsamplingProfile] = {
    "low": DownsamplingProfile(raw_retention_days=90, rollup_interval="1h"),
    "medium": DownsamplingProfile(raw_retention_days=30, rollup_interval="1h"),
    "high": DownsamplingProfile(raw_retention_days=7, rollup_interval="6h"),
}
# Bumping this changes the rollup view name, so a definition change is additive
# instead of conflicting with a view an older build created.
QUESTDB_DOWNSAMPLING_SCHEMA_VERSION = 1
QUESTDB_DOWNSAMPLING_STATE_TABLE = "_crowdsec_downsampling"
QUESTDB_DOWNSAMPLING_DISABLED_PROFILE = "disabled"

QUESTDB_DOWNSAMPLING = os.getenv("QUESTDB_DOWNSAMPLING", "").strip().lower()
if QUESTDB_DOWNSAMPLING and QUESTDB_DOWNSAMPLING not in QUESTDB_DOWNSAMPLING_PROFILES:
    raise _exit(
        "Config Error: QUESTDB_DOWNSAMPLING must be empty or one of "
        f"{', '.join(sorted(QUESTDB_DOWNSAMPLING_PROFILES))}, got {QUESTDB_DOWNSAMPLING!r}"
    )

# Per-event export (LAPI GET /v1/alerts) -----------------------------------
# The decision export above writes one point per alert. This second, optional
# export writes one point per *event* inside an alert, which is what carries
# the request details (http_path, http_verb, target_fqdn, target_user).
EVENTS_ENABLED = _env_bool("EVENTS_ENABLED", False)
EVENTS_TABLE = os.getenv("EVENTS_TABLE", "").strip() or f"{QUESTDB_TABLE}_events"


def _validate_questdb_event_table(backend: str, events_enabled: bool, alert_table: str, event_table: str) -> None:
    if backend == "questdb" and events_enabled and alert_table == event_table:
        raise _exit("Config Error: EVENTS_TABLE must differ from QUESTDB_TABLE")


_validate_questdb_event_table(METRICS_BACKEND, EVENTS_ENABLED, QUESTDB_TABLE, EVENTS_TABLE)

# LAPI `since` window of the event export, derived from the schedule and the QuestDB retention.
# Every run resends the whole window and the backend deduplicates.
EVENTS_SINCE = events_window(
    RUN_INTERVAL_SECONDS, one_shot=RUN_ONCE, ttl_days=QUESTDB_TTL_DAYS if METRICS_BACKEND == "questdb" else None
)

__all__ = [
    "CROWDSEC_LAPI_CREDENTIALS_PATH",
    "CROWDSEC_LAPI_MACHINE_ID",
    "CROWDSEC_LAPI_PASSWORD",
    "CROWDSEC_LAPI_TIMEOUTS",
    "CROWDSEC_LAPI_URL",
    "CROWDSEC_LAPI_VALIDATE_CERTIFICATE",
    "EVENTS_ENABLED",
    "EVENTS_SINCE",
    "EVENTS_TABLE",
    "HOSTNAME_OVERRIDE",
    "INFLUXDB_BUCKET",
    "INFLUXDB_CIPHERS",
    "INFLUXDB_ORGANIZATION",
    "INFLUXDB_PORT",
    "INFLUXDB_TOKEN",
    "INFLUXDB_URL",
    "INFLUXDB_USE_HTTPS",
    "INFLUXDB_VALIDATE_CERTIFICATE",
    "LOG_LEVEL",
    "LOG_SOURCE",
    "METRICS_BACKEND",
    "QUESTDB_DOWNSAMPLING",
    "QUESTDB_DOWNSAMPLING_DISABLED_PROFILE",
    "QUESTDB_DOWNSAMPLING_PROFILES",
    "QUESTDB_DOWNSAMPLING_SCHEMA_VERSION",
    "QUESTDB_DOWNSAMPLING_STATE_TABLE",
    "QUESTDB_PASSWORD",
    "QUESTDB_PORT",
    "QUESTDB_TABLE",
    "QUESTDB_TOKEN",
    "QUESTDB_TTL",
    "QUESTDB_TTL_DAYS",
    "QUESTDB_URL",
    "QUESTDB_USERNAME",
    "QUESTDB_USE_HTTPS",
    "QUESTDB_VALIDATE_CERTIFICATE",
    "REQUEST_TIMEOUT_CAP",
    "RUN_INTERVAL_SECONDS",
    "RUN_ONCE",
]
