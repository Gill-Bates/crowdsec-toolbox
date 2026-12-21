#!/usr/bin/env python3
#
# crowdsec-abuse-reporter/app/reportbody.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Human-readable mail body and X-ARF v4.2.0 JSON rendering, with secret redaction of context.
import base64
import hashlib
import ipaddress
import json
import logging
import re
import textwrap
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

if TYPE_CHECKING:
    from app.geoip import GeoInfo

logger = logging.getLogger(__name__)

# Exact normalized keys (hyphens → underscores, lowercased).
_SENSITIVE_CONTEXT_EXACT: frozenset[str] = frozenset(
    {
        "authorization",
        "cookie",
        "set_cookie",
        "x_api_key",
        "x_auth_token",
        "proxy_authorization",
        "password",
        "passwd",
        "secret",
        "token",
        "session",
        "session_id",
        "jwt",
        "csrf",
        "api_key",
    }
)


def _normalize_key(key: str) -> str:
    """Lowercase a context key and map hyphens to underscores."""
    return key.strip().lower().replace("-", "_")


def _is_sensitive_key(key: str) -> bool:
    normalized = _normalize_key(key)
    if normalized in _SENSITIVE_CONTEXT_EXACT:
        return True
    return "password" in normalized or normalized.endswith(("_token", "_secret", "_key"))


# Context keys whose value is a URL or request path. Their own name is harmless,
# so key-based redaction never fires, but the query string they carry routinely
# holds reset tokens, session ids and api keys from the logged request. The
# report goes to an external abuse desk, so those values are redacted in place.
_URI_CONTEXT_KEYS: frozenset[str] = frozenset(
    {
        "uri",
        "url",
        "target_uri",
        "request_uri",
        "path",
        "http_path",
        "http_referer",
        "referer",
        "referrer",
    }
)

_QUERY_CONTEXT_KEYS: frozenset[str] = frozenset(
    {
        "args",
        "http_args",
        "query",
        "query_string",
    }
)


def _redact_query(query: str) -> str:
    """Redact sensitive parameters inside a urlencoded query string."""
    if not query:
        return query
    pairs = parse_qsl(query, keep_blank_values=True)
    # Rebuild only when something is actually redacted: urlencode re-quotes
    # every value, which would needlessly rewrite benign paths in the evidence.
    if not any(_is_sensitive_key(key) for key, _ in pairs):
        return query
    return urlencode([(key, "[REDACTED]" if _is_sensitive_key(key) else value) for key, value in pairs])


def _redact_uri(value: str) -> str:
    """Redact sensitive query parameters and URL userinfo while keeping the URI readable."""
    try:
        parts = urlsplit(value)
    except ValueError:
        # Unparseable (e.g. unbalanced IPv6 bracket): drop query and userinfo wholesale.
        return re.sub(r"//[^/?#]*@", "//[REDACTED]@", value.partition("#")[0].partition("?")[0])
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "[REDACTED]@" + netloc.rpartition("@")[2]
    redacted_query = _redact_query(parts.query)
    if redacted_query == parts.query and netloc == parts.netloc:
        return value
    return urlunsplit((parts.scheme, netloc, parts.path, redacted_query, parts.fragment))


MAX_FIELD_LENGTH = 2_000
MAX_LIST_ITEMS = 20
MAX_DICT_ITEMS = 50

# Width to which labels are padded so values line up in monospace clients,
# while staying readable in proportional-font clients (no dot-leaders).
_LABEL_WIDTH = 18

# Plain-text lines stay within 76 columns (RFC 5322 recommends 78; 76 also avoids quoted-printable soft breaks).
_MAX_LINE_WIDTH = 76
# A label whose padded prefix is wider than this moves its value to the next line.
_MAX_PREFIX_WIDTH = 32


def _wrap(text: str, initial_indent: str, subsequent_indent: str) -> list[str]:
    """Wrap one logical line to the line width; long tokens are split as a last resort."""
    return textwrap.wrap(
        text,
        width=_MAX_LINE_WIDTH,
        initial_indent=initial_indent,
        subsequent_indent=subsequent_indent,
        break_long_words=True,
        break_on_hyphens=False,
    )


def _field(label: str, value: Any) -> str:
    """Render a 'Label: value' line with a padded label, wrapped under the value column."""
    field_name = f"{label}:"
    padding = " " * max(_LABEL_WIDTH - len(field_name), 1)
    prefix = f"  {field_name}{padding}"
    lines: list[str] = []
    if len(prefix) > _MAX_PREFIX_WIDTH:
        lines.extend(_wrap(f"  {field_name}", "", "    "))
        first_indent = rest_indent = "      "
    else:
        first_indent, rest_indent = prefix, " " * len(prefix)
    value_lines = str(value).splitlines() or [""]
    for index, value_line in enumerate(value_lines):
        indent = first_indent if index == 0 and not lines else rest_indent
        wrapped = _wrap(value_line.strip(), indent, rest_indent)
        lines.extend(wrapped or [indent.rstrip()])
    return "\n".join(lines)


def _section(title: str) -> str:
    """Render a section heading underlined with dashes."""
    return f"{title}\n{'-' * len(title)}"


def _wrap_long_lines(text: str) -> str:
    """Wrap every line over the line width, keeping its indent for continuation lines."""
    out: list[str] = []
    for line in text.split("\n"):
        if len(line) <= _MAX_LINE_WIDTH:
            out.append(line)
            continue
        leading = line[: len(line) - len(line.lstrip())]
        out.extend(_wrap(line.strip(), leading, leading + "  " if leading else ""))
    return "\n".join(out)


def _is_present(value: Any) -> bool:
    """True when a value is worth showing (not empty / None / 'N/A')."""
    return value not in (None, "", "N/A") and str(value).strip().lower() not in (
        "n/a",
        "none",
    )


def _extract_report_ip(alert: dict[str, Any]) -> str:
    """Resolve the offending IP across the alert/decision shapes CrowdSec emits.

    The LAPI alert *list* often omits source.ip; the address then lives in the
    decision's top-level ``value`` (scope Ip) or in the decisions array.
    """
    source = alert.get("source", {})
    if isinstance(source, dict):
        ip = source.get("ip")
        if _is_present(ip):
            return str(ip)
        value = source.get("value")
        if _is_present(value) and str(source.get("scope", "")).lower() == "ip":
            return str(value)

    top_value = single_host_ip(alert.get("value"))
    if top_value:
        return top_value

    for decision in alert.get("decisions") or []:
        if not isinstance(decision, dict):
            continue
        decision_value = single_host_ip(decision.get("value"))
        if decision_value:
            return decision_value

    return "unknown"


def single_host_ip(value: Any) -> str | None:
    """Return the address when value denotes exactly one host, else None.

    A range (e.g. "1.2.3.0/24") must never be reduced to its network address
    here: this IP is what the outgoing report names as the offender, and the
    network address usually belongs to a different party than the banned host.
    """
    if not _is_present(value):
        return None
    try:
        network = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        return None
    return str(network.network_address) if network.num_addresses == 1 else None


def _dict_or_empty(value: Any) -> dict[str, Any]:
    """Return value if it is a dict, else an empty dict.

    CrowdSec can emit unexpected shapes for source/context fields; using this
    guard prevents AttributeError/TypeError downstream and keeps processing
    intact even when the alert data is malformed.
    """
    return value if isinstance(value, dict) else {}


def _lookup_geo(ip: str) -> GeoInfo | None:
    """Return GeoIP data for ip, or None: enrichment is optional and never fatal."""
    if ip == "unknown":
        return None
    try:
        from app.geoip import lookup

        return lookup(ip)
    except Exception:
        return None


def _decisions_for(alert: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the alert's decisions, falling back to the object itself when it
    is a single derived decision (carries type/scope/value at top level)."""
    decisions = alert.get("decisions")
    if isinstance(decisions, list):
        # Consumers treat every entry as a mapping. A single malformed element
        # from upstream would otherwise abort the whole report build, so drop
        # non-dict entries instead of propagating them.
        valid = [decision for decision in decisions if isinstance(decision, dict)]
        if valid:
            return valid
    if alert.get("type") or alert.get("scope") or alert.get("value"):
        return [alert]
    return []


def build_mail_body(alert: dict[str, Any], hostname: str, ip: str | None = None) -> str:
    """Build the plain-text abuse report body from a CrowdSec alert.

    Args:
        alert: CrowdSec alert dictionary
        hostname: Reporting host identifier
        ip: Offender already derived by the caller; derived from the alert when omitted
    """
    alert_id = _extract_alert_id(alert)
    source = _dict_or_empty(alert.get("source"))
    ip = ip or _extract_report_ip(alert)
    scenario = _limit_value(alert.get("scenario", "unknown"))

    created_at = format_timestamp(alert.get("created_at"))
    start_at = format_timestamp(alert.get("start_at"))
    stop_at = format_timestamp(alert.get("stop_at"))

    geo = _lookup_geo(ip)

    blocking_reasons = extract_blocking_reasons(_decisions_for(alert))
    context_details = extract_context_details(_dict_or_empty(alert.get("context")), alert)
    network_info = extract_network_info(source, geo)

    message = str(_limit_value(alert.get("message", ""))).strip()
    events_count = alert.get("events_count", "N/A")

    lines: list[str] = []
    lines.append(f"ABUSE REPORT — {scenario} from {ip}")
    lines.append("")
    lines.append("Dear Abuse Team,")
    lines.append("")
    lines.append(
        "we detected abusive activity originating from an IP address in your "
        "network and kindly ask you to investigate. A machine-readable X-ARF "
        "report is attached for automated processing."
    )
    lines.append("")

    lines.append(_section("INCIDENT"))
    lines.append(_field("IP address", ip))
    lines.append(_field("Activity", scenario))
    if _is_present(events_count):
        lines.append(_field("Events", events_count))
    lines.append(_field("First seen", start_at))
    lines.append(_field("Last seen", stop_at))
    lines.append(_field("Reported at", created_at))
    lines.append(_field("Reported by", hostname))
    lines.append(_field("Alert ID", alert_id))
    lines.append("")

    lines.append(_section("BLOCKING DECISION"))
    lines.append(blocking_reasons)
    lines.append("")

    if network_info.strip():
        lines.append(_section("NETWORK"))
        lines.append(network_info)
        lines.append("")

    if context_details and context_details != "No specific context information available.":
        lines.append(_section("REQUEST CONTEXT"))
        lines.append(context_details)
        lines.append("")

    if message:
        lines.append(_section("NOTES"))
        lines.append(f"  {message}")
        lines.append("")

    lines.append(_section("WHAT WE ASK"))
    lines.append("  1. Investigate the originating system for compromise")
    lines.append("  2. Check for malware, botnet activity or misconfiguration")
    lines.append("  3. Review firewall and security logs for related activity")
    lines.append("  4. If compromised, clean and secure the system")
    lines.append("")

    lines.append(
        "This report was generated automatically by our abuse reporting system "
        "based on CrowdSec metrics (https://www.crowdsec.net/). Please include "
        "the IP address and timestamps above when replying."
    )

    return _wrap_long_lines("\n".join(lines).strip())


def _extract_alert_id(alert: dict[str, Any]) -> str:
    """Return the alert identifier as a string, or 'unknown' if none is present."""
    if alert.get("alert_id"):
        return str(alert["alert_id"])
    if alert.get("alert_ids"):
        return str(alert["alert_ids"][0])
    if alert.get("id"):
        return str(alert["id"])
    if alert.get("uuid"):
        return str(alert["uuid"])
    return "unknown"


def normalize_timestamp(timestamp: object) -> str:
    """Normalize timestamp to ISO 8601 with UTC timezone, or return empty string."""
    if not isinstance(timestamp, str) or not timestamp.strip():
        return ""
    try:
        dt = datetime.fromisoformat(timestamp)
    except ValueError:
        return ""
    if dt.tzinfo is None:
        # CrowdSec emits RFC3339 with an offset; a naive value means an unusual
        # producer. UTC stays the best available reading — dropping the stamp
        # would leave _xarf_timestamp() without an incident time and fail the
        # report — but it must not be silent.
        logger.warning("Timestamp %r has no timezone; assuming UTC for the report", timestamp)
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat()


def _xarf_timestamp(alert: dict[str, Any]) -> str:
    """Return the incident start as UTC timestamp for the X-ARF report.

    Raises ValueError without a usable start_at/created_at: the schema defines
    the field as the time the incident occurred, which "now" would only invent.
    The caller records the alert as a failed send instead of mailing a false time.
    """
    timestamp = normalize_timestamp(alert.get("start_at")) or normalize_timestamp(alert.get("created_at"))
    if not timestamp:
        raise ValueError("alert has no usable start_at or created_at; the X-ARF incident time is required")
    return timestamp


XARF_VERSION = "4.2.0"
# Per-item decoded evidence limit of the v4.2.0 core schema (evidence_item.size maximum).
XARF_MAX_EVIDENCE_BYTES = 5_242_880

# Maps whole name tokens of a CrowdSec scenario (split on non-alphanumerics) to an
# intent that _xarf_classification() turns into a category/type valid under XARF v4.2.0.
# Evaluated in order, most specific first; first match wins. Token matching avoids
# substring hits such as "rce" in "resource" or "rdp" in "wordpress".
_XARF_SCENARIO_RULES: list[tuple[frozenset[str], str]] = [
    (frozenset({"bruteforce", "brute", "bf", "login"}), "login"),
    (frozenset({"sqli", "sql"}), "sqli"),
    (
        frozenset({"exploit", "exploits", "injection", "xss", "lfi", "rfi", "rce", "cve", "traversal"}),
        "exploit",
    ),
    (frozenset({"malware", "botnet", "c2", "backdoor", "backdoors", "rootkit"}), "malware"),
    (frozenset({"ddos", "flood", "amplification"}), "ddos"),
    (frozenset({"spam", "phish", "phishing"}), "spam"),
    (frozenset({"scan", "scans", "crawl", "probe", "probes", "probing", "spider", "fingerprint"}), "scan"),
]

# The first protocol named in the scenario wins. All of them run over TCP,
# which is the only transport fact the scenario implies.
_XARF_PROTOCOLS = frozenset({"ssh", "rdp", "ftp", "smtp", "http", "imap", "pop3"})

# Intents whose v4.2.0 type schema requires source_port when the source is an IP.
_XARF_PORT_REQUIRED = frozenset({"login", "ddos"})

# threat_type reported when the scenario fits no connection type (free text in the schema).
_XARF_THREAT_TYPES = {
    "login": "brute_force",
    "scan": "scan",
    "sqli": "sql_injection",
    "exploit": "exploit_attempt",
    "ddos": "ddos",
    "spam": "spam",
    "malware": "malware",
}

_CVE_RE = re.compile(r"cve-\d{4}-\d{4,}", re.IGNORECASE)
_PORT_CONTEXT_KEYS = ("source_port", "src_port", "sport")


def _scenario_tokens(scenario: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9]+", scenario.lower()) if t]


def _scenario_intent(scenario: str) -> tuple[str | None, str | None]:
    """Return (intent | None, application protocol | None) for a CrowdSec scenario name."""
    tokens = _scenario_tokens(scenario)
    protocol = next((t for t in tokens if t in _XARF_PROTOCOLS), None)
    for keywords, intent in _XARF_SCENARIO_RULES:
        if any(t in keywords for t in tokens):
            return intent, protocol
    return None, protocol


def _extract_source_port(context: dict[str, Any]) -> int | None:
    """Return the offender's source port only when the alert states exactly one."""
    for key in _PORT_CONTEXT_KEYS:
        value = context.get(key)
        if isinstance(value, bool) or not isinstance(value, (int, str)):
            continue
        text = str(value).strip()
        if text.isdecimal() and 1 <= int(text) <= 65535:
            return int(text)
    return None


def _xarf_classification(scenario: str, source_port: int | None) -> tuple[str, str, dict[str, Any]]:
    """Return (category, type, type-specific fields) valid under the v4.2.0 schemas.

    Only facts the alert supports are used. Where a connection type needs a
    field the alert cannot supply (source_port, a transport protocol), the
    report is filed as reputation/threat_intelligence, which needs neither.
    """
    intent, app_protocol = _scenario_intent(scenario)
    transport = "tcp" if app_protocol else None
    service: dict[str, Any] = {"service": app_protocol} if app_protocol else {}

    if intent in _XARF_PORT_REQUIRED and transport and source_port:
        xarf_type = "login_attack" if intent == "login" else "ddos"
        return "connection", xarf_type, {"protocol": transport, **service}
    if intent == "sqli" and transport:
        return "connection", "sql_injection", {"protocol": transport}
    if intent in ("scan", "exploit"):
        if intent == "exploit":
            scan_type = "web_vuln_scan" if app_protocol == "http" else "vulnerability_scan"
        else:
            scan_type = "port_scan" if {"port", "ports"} & set(_scenario_tokens(scenario)) else "mixed"
        fields: dict[str, Any] = {
            "scan_type": scan_type,
            "protocol": transport or "mixed",
            **({"targeted_services": [app_protocol]} if app_protocol else {}),
        }
        cves = sorted({m.upper() for m in _CVE_RE.findall(scenario)})
        if cves:
            fields["vulnerabilities_probed"] = cves
        return "connection", "vulnerability_scan", fields
    threat_type = _XARF_THREAT_TYPES.get(intent or "", "other")
    return "reputation", "threat_intelligence", {"threat_type": threat_type, **service}


def _xarf_contact(sender_email: str, sender_name: str) -> dict[str, str]:
    """Build an XARF v4 reporter/sender object (org, contact, domain)."""
    domain = sender_email.rsplit("@", maxsplit=1)[-1] if "@" in sender_email else sender_email
    org = sender_name.strip() or domain
    return {"org": org[:200], "contact": sender_email, "domain": domain}


def _evidence_item(content: dict[str, Any], description: str) -> dict[str, Any]:
    """Wrap a JSON-serializable dict as a base64 XARF evidence item with SHA-256 hash."""
    raw = json.dumps(content, ensure_ascii=False).encode("utf-8")
    if len(raw) > XARF_MAX_EVIDENCE_BYTES:
        # Truncating evidence would misstate it; fail the build so the alert is recorded as failed.
        raise ValueError(f"evidence item is {len(raw)} bytes, above the X-ARF limit of {XARF_MAX_EVIDENCE_BYTES}")
    return {
        "content_type": "application/json",
        "description": description,
        "payload": base64.b64encode(raw).decode("ascii"),
        "hash": f"sha256:{hashlib.sha256(raw).hexdigest()}",
        "size": len(raw),
    }


def build_xarf_report(alert: dict[str, Any], hostname: str, ip: str | None = None) -> str:  # noqa: ARG001 public signature, kept for callers
    """Build an XARF v4.2.0 abuse report (JSON) from a CrowdSec alert.

    ip is the offender the caller already derived (alert, context or meta); it
    is validated here and derived from the alert when omitted.

    Schema: https://github.com/xarf/xarf-spec/tree/v4.2.0/schemas
    Core fields follow xarf-core.json; category/type and the type-specific
    fields follow the matching schema in schemas/v4/types/. CrowdSec-specific
    data travels as a base64 JSON evidence item.
    """
    from app.config import SENDER_NAME, SMTP_SENDER

    alert_id = _extract_alert_id(alert)
    source = _dict_or_empty(alert.get("source"))
    ip = ip or _extract_report_ip(alert)
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        # source_identifier is the offender the report accuses; never send a placeholder.
        raise ValueError(f"X-ARF report needs a valid source IP, got {ip!r}") from None
    scenario = _limit_value(alert.get("scenario", "unknown"))

    start_at = normalize_timestamp(alert.get("start_at"))
    stop_at = normalize_timestamp(alert.get("stop_at"))

    geo = _lookup_geo(ip) or {}

    decisions = ensure_decisions_format(_decisions_for(alert))
    context_data = extract_context_for_json(_dict_or_empty(alert.get("context")), alert)

    source_port = _extract_source_port(context_data)
    category, xarf_type, type_fields = _xarf_classification(str(scenario), source_port)
    reporter = _xarf_contact(SMTP_SENDER, SENDER_NAME)

    # GeoIP-enriched geo fields (fall back to CrowdSec source metadata)
    country = geo.get("country") or _limit_value(source.get("cn"))
    city = geo.get("city")
    asn_num = geo.get("asn") or _limit_value(source.get("as_number"))
    asn_name = geo.get("provider") or _limit_value(source.get("as_name"))

    timestamp = _xarf_timestamp(alert)
    crowdsec_evidence = {
        "alert_id": alert_id,
        "scenario": scenario,
        "events_count": alert.get("events_count", 0),
        "start_at": start_at,
        "stop_at": stop_at,
        "message": _limit_value(alert.get("message", "")),
        "decisions": decisions,
        "source": {
            "ip": ip,
            "country": country,
            "city": city,
            "as_number": asn_num,
            "as_name": asn_name,
            "range": _limit_value(source.get("range")),
        },
        "context": context_data,
        "simulated": alert.get("simulated", False),
    }

    xarf_payload: dict[str, Any] = {
        "xarf_version": XARF_VERSION,
        "report_id": str(uuid.uuid4()),
        "timestamp": timestamp,
        "reporter": reporter,
        "sender": reporter,
        "source_identifier": ip,
        **({"source_port": source_port} if source_port else {}),
        "category": category,
        "type": xarf_type,
        "evidence_source": "ids_detection",
        "description": f"Automated security alert: {scenario}"[:1000],
        **type_fields,
        "first_seen": start_at or timestamp,
        **({"last_seen": stop_at} if stop_at else {}),
        "evidence": [_evidence_item(crowdsec_evidence, "CrowdSec alert data (JSON)")],
        "tags": ["source:crowdsec"],
        "remarks": (
            "This report was generated automatically by our abuse reporting "
            "system based on CrowdSec metrics (https://www.crowdsec.net/) "
            "and formatted according to XARF v4 (https://xarf.org/)."
        ),
    }

    return json.dumps(xarf_payload, ensure_ascii=False, indent=2)


def ensure_decisions_format(decisions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Reduce decisions to the fixed, length-bounded key set used in the X-ARF evidence.

    The only caller (`build_xarf_report()`) passes `_decisions_for()`'s output,
    which already contains only dicts; a non-dict entry would raise here.
    """
    formatted_decisions = []
    for decision in decisions:
        formatted_decision = {
            "type": _limit_value(decision.get("type", "unknown")),
            "scope": _limit_value(decision.get("scope", "unknown")),
            "value": _limit_value(decision.get("value", "unknown")),
            "origin": _limit_value(decision.get("origin", "unknown")),
            "duration": _limit_value(decision.get("duration", "unknown")),
            "scenario": _limit_value(decision.get("scenario", "unknown")),
        }
        formatted_decisions.append(formatted_decision)

    return formatted_decisions


def extract_network_info(
    source: dict[str, Any],
    geo: GeoInfo | None = None,
) -> str:
    """Format network information for the email body.

    GeoIP data (from the local MaxMind DB) takes priority over CrowdSec
    metadata, which can be stale or absent. Falls back to source fields when
    GeoIP is unavailable.
    """
    network_lines: list[str] = []

    # Country — prefer GeoIP ISO code; fall back to CrowdSec cn field
    country = (geo or {}).get("country") or source.get("cn")
    if _is_present(country):
        network_lines.append(_field("Country", country))

    # City — only available via GeoIP (CrowdSec does not provide it)
    city = (geo or {}).get("city")
    if _is_present(city):
        network_lines.append(_field("City", city))

    # Provider / ASN — prefer GeoIP ASN DB; fall back to CrowdSec as_* fields
    geo_asn = (geo or {}).get("asn")
    geo_provider = (geo or {}).get("provider")
    cs_asn = source.get("as_number")
    cs_name = source.get("as_name")

    if _is_present(geo_asn) or _is_present(geo_provider):
        asn_str = f"AS{geo_asn}" if _is_present(geo_asn) else ""
        if _is_present(geo_provider):
            asn_str = f"{asn_str} — {geo_provider}".removeprefix(" — ")
        network_lines.append(_field("Provider", asn_str))
    elif _is_present(cs_asn) or _is_present(cs_name):
        asn_str = f"AS{cs_asn}" if _is_present(cs_asn) else ""
        if _is_present(cs_name):
            asn_str = f"{asn_str} ({cs_name})".strip()
        network_lines.append(_field("Provider", asn_str))

    if _is_present(source.get("range")):
        network_lines.append(_field("Range", source.get("range")))

    return "\n".join(network_lines)


def extract_context_details(context_data: dict[str, Any], alert: dict[str, Any]) -> str:
    """Format the redacted alert context (context plus meta) as report lines.

    Returns a placeholder sentence when no line remains after suppression.
    """
    context_lines = []

    combined_context = _combine_context_sources(context_data, alert)

    for key, value in combined_context.items():
        formatted_line = _format_context_line(key, value)
        if formatted_line:
            context_lines.append(formatted_line)

    if not context_lines:
        return "No specific context information available."

    return "\n".join(context_lines)


# Preferred display order for context keys (most relevant first)
_CONTEXT_KEY_ORDER = [
    "username",
    "user",
    "service",
    "user_agent",
    "method",
    "status",
    "path",
    "target_uri",
    "headers",
    "http_path",
    "http_args",
    "source_ip",
]

# Keys suppressed from REQUEST CONTEXT because they are either:
# - raw duplicates of labeled fields already rendered above
#   (http_verb → HTTP Method, http_status → HTTP Status, http_user_agent → User-Agent)
# - CrowdSec geo-enrichment that belongs in NETWORK, not here
# - zero-value noise or internal-only fields
_CONTEXT_SUPPRESSED_KEYS: frozenset[str] = frozenset(
    {
        # raw duplicates of labeled context keys
        "http_verb",
        "http_status",
        "http_user_agent",
        # CrowdSec geo enrichment — shown in NETWORK via GeoIP
        "ASNNumber",
        "ASNOrg",
        "IsInEU",
        "IsoCode",
        "SourceRange",
        # noise / redundant
        "log_type",
        "timestamp",  # redundant with First/Last seen in INCIDENT
        "source_ip",  # redundant with IP address in INCIDENT
        "http_args_len",  # zero-value has no value for the recipient
    }
)


def _limit_value(value: Any) -> Any:
    """Bound large values before including them in reports."""
    if isinstance(value, str):
        return value[:MAX_FIELD_LENGTH]
    if isinstance(value, list):
        return [_limit_value(item) for item in value[:MAX_LIST_ITEMS]]
    if isinstance(value, dict):
        limited_items = list(value.items())[:MAX_DICT_ITEMS]
        return {key: _limit_value(item) for key, item in limited_items}
    return value


# A folded header (obs-fold) continues on indented lines; a continuation that
# itself starts with "Name:" is a separate header and is judged on its own.
_HEADER_LINE_RE = re.compile(
    r"^([ \t]*)([A-Za-z][\w.-]*)([ \t]*:[ \t]*)"
    r"((?:.+(?:\n[ \t]+(?![A-Za-z][\w.-]*[ \t]*:).*)*)|(?:\n[ \t]+(?![A-Za-z][\w.-]*[ \t]*:).*)+)$",
    re.MULTILINE,
)


def _redact_header_lines(text: str) -> str:
    """Redact the value of 'Name: value' lines whose name is a sensitive key.

    Raw header lists and multi-line header strings carry the secret in the text,
    not under a dict key, so key-based redaction alone would let them through.
    """

    def _mask(match: re.Match[str]) -> str:
        if _is_sensitive_key(match.group(2)):
            return f"{match.group(1)}{match.group(2)}{match.group(3)}[REDACTED]"
        return match.group(0)

    return _HEADER_LINE_RE.sub(_mask, text)


def _redact_context_value(key: str, value: Any) -> Any:
    """Redact secrets in a context value and bound its size, recursing into dicts and lists.

    Covers sensitive keys, 'Name: value' header lines, and URI/query strings.
    """
    if _is_sensitive_key(key):
        return "[REDACTED]"
    normalized_key = _normalize_key(key)
    if isinstance(value, str):
        value = _redact_header_lines(value)
        if normalized_key in _URI_CONTEXT_KEYS:
            return _limit_value(_redact_uri(value))
        if normalized_key in _QUERY_CONTEXT_KEYS:
            return _limit_value(_redact_query(value))
    if isinstance(value, dict):
        return {
            sub_key: _redact_context_value(str(sub_key), sub_value)
            for sub_key, sub_value in list(value.items())[:MAX_DICT_ITEMS]
        }
    if isinstance(value, list):
        return [_redact_context_value(key, item) for item in value[:MAX_LIST_ITEMS]]
    return _limit_value(value)


def _combine_context_sources(context_data: dict[str, Any], alert: dict[str, Any]) -> dict[str, Any]:
    """Merge context and alert meta into one redacted dict with stable key order.

    Meta entries override context keys of the same name. Keys follow
    _CONTEXT_KEY_ORDER; unknown keys are appended alphabetically.
    """
    raw_combined = context_data.copy() if context_data else {}

    if alert and "meta" in alert and isinstance(alert["meta"], list):
        meta_context = _extract_meta_context(alert["meta"])
        raw_combined.update(meta_context)

    ordered_result = {}
    for key in _CONTEXT_KEY_ORDER:
        if key in raw_combined:
            ordered_result[key] = raw_combined.pop(key)

    for key in sorted(raw_combined.keys()):
        ordered_result[key] = raw_combined[key]

    return {key: _redact_context_value(key, value) for key, value in ordered_result.items()}


def json_safe_parse(value: str, *, key: str = "") -> Any:
    """Safely parse JSON strings with fallback to original value.

    The key is logged on failure instead of the raw value to prevent
    sensitive meta fields from appearing in debug logs.
    """
    if not isinstance(value, str):
        return value

    stripped = value.strip()
    if stripped.startswith(("[", "{")) and stripped.endswith(("]", "}")):
        try:
            return json.loads(stripped)
        except json.JSONDecodeError as e:
            logger.debug("JSON parsing failed for context key %r: %s", key, e)
            return value
    return value


def _extract_meta_context(meta_list: list[dict[str, Any]]) -> dict[str, Any]:
    """Extract and parse meta information from alert meta list."""
    context = {}

    for meta_item in meta_list:
        if not isinstance(meta_item, dict):
            continue

        key = meta_item.get("key")
        value = meta_item.get("value")

        if not key or value is None:
            continue

        context[str(key)] = json_safe_parse(value, key=str(key))

    return context


# Context keys rendered under a fixed label, list values joined with ", ".
_JOINED_CONTEXT_LABELS: dict[str, str] = {
    "username": "Username(s)",
    "user": "Username(s)",
    "usernames": "Username(s)",
    "service": "Service",
    "method": "HTTP Method",
    "status": "HTTP Status",
}


def _format_context_line(key: str, value: Any) -> str | None:
    """Format one context key-value pair, or return None for a suppressed key."""
    if key in _CONTEXT_SUPPRESSED_KEYS:
        return None

    if key in _JOINED_CONTEXT_LABELS:
        text = ", ".join(str(v) for v in value) if isinstance(value, list) else value
        return _field(_JOINED_CONTEXT_LABELS[key], text)

    if key == "user_agent":
        if isinstance(value, list):
            # Deduplicate while preserving order; show at most 3 distinct UAs.
            seen: list[str] = []
            for ua in value:
                ua_s = str(ua)
                if ua_s not in seen:
                    seen.append(ua_s)
                if len(seen) == 3:
                    break
            text = "; ".join(seen)
        else:
            text = str(value)
        return _field("User-Agent", text)

    if key == "target_uri":
        if isinstance(value, list):
            uri_text = ", ".join(str(v) for v in value[:3])
            if len(value) > 3:
                uri_text += f" … and {len(value) - 3} more"
            return _field("Target URIs", uri_text)
        return _field("Target URI", value)

    if key in ("path", "http_path"):
        text = ", ".join(str(v) for v in value[:5]) if isinstance(value, list) else value
        return _field("Request Path", text)

    if key == "http_args":
        text = ", ".join(str(v) for v in value[:5]) if isinstance(value, list) else value
        return _field("Query Args", text)

    if key == "headers":
        if isinstance(value, dict):
            return "\n".join(_field(f"Header {header_key}", header_value) for header_key, header_value in value.items())
        return _field("Headers", json.dumps(value, ensure_ascii=False))

    if isinstance(value, list):
        # Join simple scalar lists for readability; JSON-encode nested ones.
        if all(not isinstance(item, (dict, list)) for item in value):
            return _field(key, ", ".join(str(item) for item in value))
        return _field(key, json.dumps(value, ensure_ascii=False))

    if isinstance(value, dict):
        return _field(key, json.dumps(value, ensure_ascii=False))

    return _field(key, value)


def extract_context_for_json(context_data: dict[str, Any], alert: dict[str, Any]) -> dict[str, Any]:
    """Return the redacted context (context plus meta) for the X-ARF evidence object."""
    return _combine_context_sources(context_data, alert)


def format_timestamp(timestamp: str) -> str:
    """Format an ISO timestamp as 'YYYY-MM-DD HH:MM:SS UTC'.

    Returns 'N/A' for an empty value and the input unchanged if it cannot be parsed.
    """
    if not timestamp:
        return "N/A"

    try:
        dt = datetime.fromisoformat(timestamp)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (ValueError, TypeError) as e:
        logger.debug("Timestamp parsing failed for %r: %s", timestamp, e)
        return timestamp


def extract_blocking_reasons(decisions: list[dict[str, Any]]) -> str:
    """Format up to MAX_LIST_ITEMS decisions as headline and detail lines."""
    if not decisions:
        return "No specific blocking reasons available."

    reasons = []
    for decision in decisions[:MAX_LIST_ITEMS]:
        decision_type = str(_limit_value(decision.get("type", "unknown"))).upper()
        scope = _limit_value(decision.get("scope", "unknown"))
        value = _limit_value(decision.get("value", "unknown"))
        duration = _limit_value(decision.get("duration"))
        origin = _limit_value(decision.get("origin"))
        scenario = _limit_value(decision.get("scenario", "unknown"))

        # Normalise CrowdSec title-case scope values ("Ip" → "IP", "Range" → "Range")
        scope_display = "IP" if str(scope).lower() == "ip" else scope

        headline = f"  {decision_type}: {value} (scope {scope_display}"
        if duration:
            headline += f", for {duration}"
        headline += ")"
        reasons.append(headline)

        # Detail line indented 4 spaces (one level below the 2-space headline)
        detail = f"    scenario {scenario}"
        if origin:
            detail += f", origin {origin}"
        reasons.append(detail)

    return "\n".join(reasons)
