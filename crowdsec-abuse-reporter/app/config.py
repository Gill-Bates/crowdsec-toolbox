#!/usr/bin/env python3
#
# crowdsec-abuse-reporter/app/config.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

import ipaddress
import os
import re
from pathlib import Path
from typing import NoReturn

from gillbates_questdb_client import DownsamplingProfile, parse_ttl, ttl_days
from gillbates_smtp_client import EMAIL_REGEX

from app.adaptive import Endpoint, autowhitelist_interval, parse_endpoint, retention_days, run_interval_seconds
from app.logger import print_error, print_warning

BASE_DIR = Path(__file__).resolve().parent.parent
SETTINGS_PATH = Path(os.getenv("SETTINGS_PATH", str(BASE_DIR / "settings.env")))


def _parse_env_line(line: str) -> tuple[str, str] | None:
    """Parse a single KEY=VALUE line, dotenv-style.

    Returns None for blank lines, comments, and lines without a valid KEY.
    Supports an optional leading 'export ' prefix and strips a single layer of
    matching single or double quotes from the value. Unquoted values have
    surrounding whitespace stripped (python-dotenv semantics); quoted values
    keep their contents byte-for-byte, so a password with leading/trailing
    spaces survives when quoted.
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

    A missing file is not an error. When override is False, existing
    environment variables win (this matters for Docker, which sets
    variables via env_file before this loader runs).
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


load_settings_env(SETTINGS_PATH, override=False)


def _log_config_warning(message: str) -> None:
    """Report a config warning on stderr in the shared log layout."""
    print_warning(f"Config Warning: {message}")


def _fail_clean(message: str) -> NoReturn:
    """Print an actionable config error and exit without a Python traceback."""
    print_error(f"Config Error: {message}")
    raise SystemExit(1)


# Former operator settings whose value is now derived at runtime; a leftover value is reported, not used.
_DERIVED_SETTINGS = {
    "CROWDSEC_LAPI_TIMEOUT": "derived from the measured LAPI login round trip",
    "CROWDSEC_FETCH_ALERT_DETAILS": "details are always fetched, capped from the run interval and LAPI latency",
    "CROWDSEC_DETAIL_LIMIT": "derived from the run interval and the measured LAPI round trip",
    "PUBLIC_IP_DETECTION": "detection always runs and falls back to the local address when it finds nothing",
    "SLEEP_BETWEEN_MAILS": "mail pacing is derived from the observed SMTP latency and server pushback",
    "MAIL_CHUNK_SIZE": "mail pacing is derived from the observed SMTP latency and server pushback",
    "SLEEP_BETWEEN_CHUNKS": "mail pacing is derived from the observed SMTP latency and server pushback",
    "AUTOWHITELIST_INTERVAL": "derived from the run interval",
    "PENDING_REAP_MINUTES": "derived from the worst-case duration of one send",
}


def _warn_derived_settings() -> None:
    """Warn once per leftover variable that no longer has an effect."""
    for name, reason in _DERIVED_SETTINGS.items():
        if os.environ.get(name, "").strip():
            _log_config_warning(f"{name} is ignored: {reason}")


def _reject_control_chars(name: str, value: str) -> None:
    """Fail startup when a credential holds CR/LF/NUL, which cannot appear in a header or AUTH string."""
    if any(ch in value for ch in "\r\n\x00"):
        _fail_clean(f"{name} contains invalid control characters (CR/LF/NUL)")


def _get_int_env(name: str, default: int, *, minimum: int = 0) -> int:
    """Read an int env var with validation and fallback logging."""
    try:
        value = int(os.getenv(name, str(default)).strip())
    except ValueError:
        _log_config_warning(f"Invalid {name}, using default {default}")
        return default

    if value < minimum:
        _log_config_warning(f"{name} below {minimum}, using default {default}")
        return default

    return value


def _get_bool_env(name: str, default: bool) -> bool:
    """Read a bool env var from common true/false spellings."""
    raw = os.getenv(name)
    if raw is None:
        return default

    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False

    _log_config_warning(f"Invalid {name}, using default {default}")
    return default


_ASN_RE = re.compile(r"(?:AS)?([0-9]+)", re.IGNORECASE)


def normalize_asn(value: object) -> str:
    """Reduce an ASN to its bare digits so 'AS8881', 'as8881', ' 8881 ' and the
    integer 8881 all compare equal. Returns '' when the value is not a plain
    ASN.

    Deliberately strict: WHITELISTED_ASN suppresses reporting outright, so a
    malformed entry must not silently resolve to a different ASN. Digit-scraping
    would turn 'AS12foo34' into '1234' and whitelist an unrelated network.
    """
    match = _ASN_RE.fullmatch(str(value).strip())
    return match.group(1) if match else ""


# Do not normalize the secret: a password may legitimately contain leading or
# trailing spaces, and silently stripping them causes confusing auth failures.
# Only reject characters that cannot appear in a valid SMTP AUTH credential.
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
_reject_control_chars("SMTP_PASSWORD", SMTP_PASSWORD)


HOSTNAME_OVERRIDE = os.getenv("HOSTNAME_OVERRIDE", "")

# Reporting identity: when HOSTNAME_OVERRIDE is empty, the routable public IP is detected (correct
# behind NAT and in Docker); only a failed detection falls back to the local, possibly private address.

SENDER_NAME = os.getenv("SENDER_NAME", "")
BCC = [a.strip() for a in os.getenv("BCC", "").split(",") if a.strip()]


# ASNs that must NEVER receive an abuse mail. Normalized to bare digits so the
# comparison is robust against the "AS" prefix (CrowdSec reports as_number as
# plain digits, e.g. "8881", while operators write "AS8881" in settings.env).
_raw_whitelist = [entry.strip() for entry in os.getenv("WHITELISTED_ASN", "").split(",") if entry.strip()]
_invalid_whitelist = [entry for entry in _raw_whitelist if not normalize_asn(entry)]
# A typo here would leave the intended network unprotected, so refuse to start.
if _invalid_whitelist:
    _fail_clean(f"WHITELISTED_ASN contains invalid entries: {', '.join(_invalid_whitelist)}")
WHITELISTED_ASN = frozenset(normalize_asn(entry) for entry in _raw_whitelist)
# Adds the ASN of the host's own public IP to the whitelist at runtime (app/autowhitelist.py).
AUTOWHITELIST = _get_bool_env("AUTOWHITELIST", True)
RUN_INTERVAL_SECONDS = run_interval_seconds(os.environ)
AUTOWHITELIST_INTERVAL = autowhitelist_interval(RUN_INTERVAL_SECONDS)


def _parse_networks(name: str, raw: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Parse a comma-separated list of IPs and CIDR ranges; a typo stops startup.

    A silently dropped entry would leave an own host reportable, so the list is strict.
    """
    networks = []
    invalid = []
    for entry in (part.strip() for part in raw.split(",")):
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            invalid.append(entry)
    if invalid:
        _fail_clean(f"{name} contains invalid entries: {', '.join(invalid)}")
    return tuple(networks)


# Own hosts and networks that must NEVER be reported; an alert about them is a false positive.
WHITELISTED_NETWORKS = _parse_networks("WHITELISTED_NETWORKS", os.getenv("WHITELISTED_NETWORKS", ""))

# Left empty when unset so the CrowdSec credentials file can supply the URL.
# A default here would always win over the file (see resolve_credentials in gillbates-crowdsec-lapi-client).
CROWDSEC_LAPI_URL = os.getenv("CROWDSEC_LAPI_URL", "").strip()
CROWDSEC_LAPI_MACHINE_ID = os.getenv("CROWDSEC_LAPI_MACHINE_ID", "").strip()
# Not stripped, for the same reason as SMTP_PASSWORD: a generated credential may
# legitimately carry edge whitespace, and silently trimming it causes permanent
# auth failures in unattended runs. Only reject what cannot appear in a header.
CROWDSEC_LAPI_PASSWORD = os.getenv("CROWDSEC_LAPI_PASSWORD", "")
_reject_control_chars("CROWDSEC_LAPI_PASSWORD", CROWDSEC_LAPI_PASSWORD)
CROWDSEC_LAPI_CREDENTIALS_PATH = os.getenv(
    "CROWDSEC_LAPI_CREDENTIALS_PATH", "/etc/crowdsec/local_api_credentials.yaml"
).strip()
CROWDSEC_LAPI_VALIDATE_CERTIFICATE = _get_bool_env("CROWDSEC_LAPI_VALIDATE_CERTIFICATE", True)

SMTP_SERVER = os.getenv("SMTP_SERVER", "smtp.example.com")


def _get_port_env(name: str, default: int) -> int:
    value = _get_int_env(name, default, minimum=1)
    if value > 65_535:
        _log_config_warning(f"{name} above 65535, using default {default}")
        return default
    return value


SMTP_PORT = _get_port_env("SMTP_PORT", 587)
SMTP_VALIDATE_CERTIFICATE = _get_bool_env("SMTP_VALIDATE_CERTIFICATE", True)
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "")
SMTP_SENDER = os.getenv("SMTP_SENDER", "abuse-reporter@example.com").strip()
# The address rule of the SMTP client (``EMAIL_REGEX``). SMTP_SENDER is the
# envelope sender and feeds the X-ARF reporter contact/domain, so "Name <addr>" is not valid.
if not EMAIL_REGEX.fullmatch(SMTP_SENDER):
    _fail_clean(f"SMTP_SENDER must be a plain e-mail address (user@domain.tld), got {SMTP_SENDER!r}")

DATA_DIR = BASE_DIR / "data"

# Working directory for the GeoLite2 databases. The container points this at a
# tmpfs and seeds it from the copy baked into the image at build time, so the
# databases never live on a persistent volume; the updater then overwrites them
# in place when a newer release exists. Direct host runs keep them under data/.
GEOIP_DIR = Path(os.getenv("GEOIP_DIR", "").strip() or (DATA_DIR / "geolite2"))

# Logging verbosity for the stdlib logger (crowdsec.py, reportbody.py, …).
# DEBUG surfaces decision/alert key matching and IP detection traces.
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").strip() or "INFO"


# Optional time-series export of report outcomes, same variable names as
# crowdsec-metrics-exporter. "none" (default) keeps the full audit trail in
# SQLite. With "influxdb2" or "questdb" the report details (recipient,
# scenario, error text) go only to that backend and SQLite keeps control data
# alone (claim/status per (AlertId, IP), contact cache, run state), so the
# same data is never stored twice.
METRICS_BACKEND = os.getenv("METRICS_BACKEND", "none").strip().lower() or "none"
if METRICS_BACKEND not in {"none", "influxdb2", "questdb"}:
    _fail_clean(f"METRICS_BACKEND must be 'none', 'influxdb2' or 'questdb', got {METRICS_BACKEND!r}")
METRICS_ENABLED = METRICS_BACKEND != "none"
METRICS_ONLY = _get_bool_env("METRICS_ONLY", False)


def _backend_endpoint(
    name: str, default_host: str, *, default_https: bool, http_port: int, https_port: int
) -> Endpoint:
    """Derive host, port and scheme from `<name>_URL`; leftover legacy variables only fill what it leaves open."""
    raw = os.getenv(f"{name}_URL", "").strip() or default_host
    legacy_port = os.getenv(f"{name}_PORT", "").strip()
    legacy_https = os.getenv(f"{name}_USE_HTTPS", "").strip()
    if legacy_port or legacy_https:
        _log_config_warning(
            f"{name}_PORT and {name}_USE_HTTPS are deprecated: put scheme and port into {name}_URL "
            f"(e.g. https://host:{https_port}); a leftover value only applies while the URL leaves it open"
        )
    try:
        return parse_endpoint(
            raw,
            default_https=default_https,
            http_port=http_port,
            https_port=https_port,
            legacy_port=int(legacy_port) if legacy_port.isdigit() else None,
            legacy_https=legacy_https.lower() in {"1", "true", "yes", "on"} if legacy_https else None,
        )
    except ValueError as e:
        _fail_clean(f"{name}_URL {raw!r} is invalid: {e}")


_INFLUXDB_ENDPOINT = _backend_endpoint("INFLUXDB", "localhost", default_https=True, http_port=8086, https_port=443)
INFLUXDB_URL = _INFLUXDB_ENDPOINT.host
INFLUXDB_PORT = _INFLUXDB_ENDPOINT.port
INFLUXDB_USE_HTTPS = _INFLUXDB_ENDPOINT.https
INFLUXDB_VALIDATE_CERTIFICATE = _get_bool_env("INFLUXDB_VALIDATE_CERTIFICATE", True)
INFLUXDB_ORGANIZATION = os.getenv("INFLUXDB_ORGANIZATION", "myOrg").strip()
INFLUXDB_BUCKET = os.getenv("INFLUXDB_BUCKET", "crowdsec").strip()
INFLUXDB_TOKEN = os.getenv("INFLUXDB_TOKEN", "")
if METRICS_BACKEND == "influxdb2" and not INFLUXDB_TOKEN:
    _fail_clean("METRICS_BACKEND=influxdb2 requires INFLUXDB_TOKEN")

_QUESTDB_ENDPOINT = _backend_endpoint("QUESTDB", "localhost", default_https=False, http_port=9000, https_port=443)
QUESTDB_URL = _QUESTDB_ENDPOINT.host
QUESTDB_PORT = _QUESTDB_ENDPOINT.port
QUESTDB_USE_HTTPS = _QUESTDB_ENDPOINT.https
QUESTDB_VALIDATE_CERTIFICATE = _get_bool_env("QUESTDB_VALIDATE_CERTIFICATE", True)
QUESTDB_TABLE = os.getenv("QUESTDB_TABLE", "crowdsec-abuse").strip() or "crowdsec-abuse"
QUESTDB_TOKEN = os.getenv("QUESTDB_TOKEN", "")
QUESTDB_USERNAME = os.getenv("QUESTDB_USERNAME", "")
QUESTDB_PASSWORD = os.getenv("QUESTDB_PASSWORD", "")

# Total retention, set as TTL on the QuestDB table (and on the rollup view when
# downsampling is on) after each write. Default 365d; "0" lifts the TTLs.
_QUESTDB_TTL_RAW = os.getenv("QUESTDB_TTL", "365d")
try:
    QUESTDB_TTL = parse_ttl(_QUESTDB_TTL_RAW)
    QUESTDB_TTL_DAYS = ttl_days(_QUESTDB_TTL_RAW)
except ValueError as _e:
    _fail_clean(str(_e))


# Row retention follows the QuestDB TTL when no explicit value is set; 0 disables cleanup.
_RETENTION_RAW = os.getenv("DB_RETENTION_DAYS", "").strip()
_RETENTION_CONFIGURED = _get_int_env("DB_RETENTION_DAYS", -1, minimum=0) if _RETENTION_RAW else -1
DB_RETENTION_DAYS = retention_days(
    None if _RETENTION_CONFIGURED < 0 else _RETENTION_CONFIGURED,
    QUESTDB_TTL_DAYS if METRICS_BACKEND == "questdb" else None,
)

# QuestDB downsampling: same profiles as crowdsec-metrics-exporter. A profile
# keeps full-resolution rows for a short window and the long-term history in a
# materialized rollup view, which then carries QUESTDB_TTL.
QUESTDB_DOWNSAMPLING_PROFILES: dict[str, DownsamplingProfile] = {
    "low": DownsamplingProfile(raw_retention_days=90, rollup_interval="1h"),
    "medium": DownsamplingProfile(raw_retention_days=30, rollup_interval="1h"),
    "high": DownsamplingProfile(raw_retention_days=7, rollup_interval="6h"),
}
# Bumping this changes the rollup view name, so a definition change is additive.
QUESTDB_DOWNSAMPLING_SCHEMA_VERSION = 1
QUESTDB_DOWNSAMPLING_STATE_TABLE = "_crowdsec_downsampling"
QUESTDB_DOWNSAMPLING_DISABLED_PROFILE = "disabled"

QUESTDB_DOWNSAMPLING = os.getenv("QUESTDB_DOWNSAMPLING", "").strip().lower()
if QUESTDB_DOWNSAMPLING and QUESTDB_DOWNSAMPLING not in QUESTDB_DOWNSAMPLING_PROFILES:
    _fail_clean(
        "QUESTDB_DOWNSAMPLING must be empty or one of "
        f"{', '.join(sorted(QUESTDB_DOWNSAMPLING_PROFILES))}, got {QUESTDB_DOWNSAMPLING!r}"
    )

for _name, _secret in (
    ("INFLUXDB_TOKEN", INFLUXDB_TOKEN),
    ("QUESTDB_TOKEN", QUESTDB_TOKEN),
    ("QUESTDB_PASSWORD", QUESTDB_PASSWORD),
):
    _reject_control_chars(_name, _secret)

_warn_derived_settings()
