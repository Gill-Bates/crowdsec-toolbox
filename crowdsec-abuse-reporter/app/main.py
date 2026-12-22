#!/usr/bin/env python3
#
# crowdsec-abuse-reporter/app/main.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""
CrowdSec → Abuse Mail Export Tool
=================================
- Fetches alerts from CrowdSec
- Deduplicates by subnet before processing
- Extracts abuse contacts via DNS-based Abuse Contact DB
- Sends abuse reports via SMTP with X-ARF attachment
- Logs processed alerts in SQLite database
"""

import atexit
import ipaddress
import json
import math
import sqlite3
import time
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime

from gillbates_shutdown_handler import SignalFlag
from gillbates_smtp_client import MAX_DELAY, sanitize_header

from app.abuse import BACKOFF_FACTOR, MAX_RETRIES, RETRY_DELAY, SMTP_TIMEOUT, UncertainSendError, send_abuse_mail
from app.abuse import split_recipients as _split_abuse_contacts
from app.abuse import validate_email as _validate_abuse_email
from app.abusix import extract_abuse_contact, get_active_nameservers
from app.adaptive import METRICS_SNAPSHOT_SECONDS, MailPacer, pending_reap_minutes, worst_case_send_seconds
from app.autowhitelist import auto_whitelisted_asns, detect_own_asns
from app.banner import print_banner
from app.config import (
    BCC,
    DB_RETENTION_DAYS,
    HOSTNAME_OVERRIDE,
    LOG_LEVEL,
    METRICS_BACKEND,
    METRICS_ENABLED,
    METRICS_ONLY,
    RUN_INTERVAL_SECONDS,
    WHITELISTED_ASN,
    WHITELISTED_NETWORKS,
    normalize_asn,
)
from app.crowdsec import (
    CrowdSecFetchError,
    _source_ip_from_meta,
    get_crowdsec_decisions,
    get_node_ip,
)
from app.database import (
    DB_PATH,
    batch_check_processed_alerts,
    claim_alert_for_send,
    cleanup_old_records,
    close_connection,
    finalize_alert,
    get_alert_stats,
    handled_ips,
    init_db,
    reap_stale_pending,
    run_db_maintenance,
    set_run_state,
)
from app.geoip import GeoIPUnavailableError
from app.logger import (
    TAGS,
    print_config_info,
    print_database_error,
    print_debug,
    print_dns_error,
    print_error,
    print_internal_ip_skipped,
    print_log,
    print_mail_error,
    print_mail_sent,
    print_no_contact_found,
    print_processing,
    print_stat_item,
    print_summary_header,
    print_warning,
    setup_logging,
)
from app.metrics import (
    MetricsError,
    WriteStatus,
    ensure_questdb_version,
    flush_points,
    format_report_line,
    get_source_host,
    measurement_name,
    outbox_limits,
    write_points,
)
from app.outbox import OutboxError, close_outbox, count_metric_points, spool_metric_points
from app.reportbody import build_mail_body, build_xarf_report, single_host_ip

# A claimed row older than one send can possibly last belongs to a dead run.
PENDING_REAP_MINUTES = pending_reap_minutes(
    worst_case_send_seconds(
        timeout=SMTP_TIMEOUT,
        max_retries=MAX_RETRIES,
        retry_delay=RETRY_DELAY,
        backoff=BACKOFF_FACTOR,
        max_delay=MAX_DELAY,
    )
)

IPV4_PREFIX_LENGTH = 24
IPV6_PREFIX_LENGTH = 48


def _validate_email(value: str | None) -> str | None:
    """Return a stripped address only when the mail sender accepts it."""
    if value is None:
        return None
    candidate = value.strip()
    return candidate if _validate_abuse_email(candidate) else None


@dataclass
class ProcessResult:
    """Outcome of processing one alert."""

    success: bool
    alert_id: int | None = None
    ip: str = ""
    scenario: str = ""
    recipient: str | None = None
    error_type: str | None = None
    error_details: str | None = None
    processing_time: float = 0.0
    # Duration of the SMTP send alone; the input of the mail pacing.
    send_seconds: float = 0.0
    db_error: bool = False
    # True once a claimed send was attempted (sent or send_error): these are
    # the outcomes exported to the metrics backend.
    finalized: bool = False
    # No SMTP exchange happened, so the outcome says nothing about the mail server.
    build_failed: bool = False


class ReportBuildError(str):
    """Error message of a report that could not be built; nothing was sent."""


@dataclass
class ProcessingStats:
    """Per-run outcome counters and timing."""

    mails_sent: int = 0
    no_contact: int = 0
    dns_errors: int = 0
    send_errors: int = 0
    database_errors: int = 0
    invalid_ips: int = 0
    invalid_alert_ids: int = 0
    whitelisted_asns: int = 0
    already_processed: int = 0
    metrics_errors: int = 0
    unexpected_errors: int = 0
    total_processing_time: float = 0.0
    start_time: float = 0.0

    def handled_alerts(self) -> int:
        """Count alerts that were handled (sent, no contact, DNS or send error).

        Alerts filtered out before handling (already processed, invalid IP or ID,
        whitelisted) are excluded.
        """
        return self.mails_sent + self.no_contact + self.dns_errors + self.send_errors

    def total_errors(self) -> int:
        return self.dns_errors + self.send_errors + self.database_errors + self.metrics_errors + self.unexpected_errors

    def average_processing_time(self) -> float:
        total = self.handled_alerts()
        return self.total_processing_time / total if total > 0 else 0.0

    def elapsed_time(self) -> float:
        return time.monotonic() - self.start_time


class GracefulInterruptHandler(SignalFlag):
    """Context manager that records SIGINT/SIGTERM so the current step can finish."""

    def __init__(self) -> None:
        super().__init__(
            on_signal=lambda signum: print_config_info(
                f"Received interrupt signal {signum}, finishing current operation"
            )
        )


def get_alert_id(alert: dict) -> int | None:
    """Extract the stable identifier used for DB idempotency.

    Decisions derived from alerts carry the alert id in ``alert_id`` /
    ``alert_ids`` — that is the intended persistence key. We fall back to the
    decision's own ``id`` only when no alert id is present, so enrichment
    availability never changes the key for the same ban between runs.
    """
    raw_id = alert.get("alert_id")

    if raw_id is None:
        alert_ids = alert.get("alert_ids")
        if isinstance(alert_ids, list) and alert_ids:
            raw_id = alert_ids[0]

    if raw_id is None:
        raw_id = alert.get("id")

    if isinstance(raw_id, bool):
        return None
    if not isinstance(raw_id, int | str):
        return None
    try:
        alert_id = int(raw_id)
    except ValueError:
        return None

    return alert_id if 0 < alert_id <= 9_223_372_036_854_775_807 else None


def _alert_source(alert: dict) -> dict:
    """Return the alert's source mapping, tolerating a malformed/missing one."""
    source = alert.get("source", {})
    return source if isinstance(source, dict) else {}


def get_alert_ip(alert: dict) -> str:
    """Return the offending IP, or 'unknown'.

    CrowdSec data can surface the source IP in multiple places depending on the
    producer and API shape: `source.ip`, `source.value` (when `scope=Ip`), the
    top-level `value`, or `source_ip` in alert context/metadata.
    """
    source = _alert_source(alert)
    ip = source.get("ip")
    if ip and ip != "unknown":
        return str(ip)

    source_value = source.get("value")
    if source_value and str(source.get("scope", "")).lower() == "ip":
        return str(source_value)

    # Flat CrowdSec decision object: the IP is in the top-level "value" (with
    # top-level "scope" Ip/Range). This is the field cscli emits for
    # `decisions list`, so it must be checked or every decision looks "unknown".
    # A Range (e.g. "1.2.3.0/24") is deliberately NOT collapsed to its network
    # address: that address is usually a different party than the one banned,
    # and reporting it would send factually wrong data to an abuse desk.
    top_value = alert.get("value")
    top_scope = str(alert.get("scope", "")).lower()
    if top_value and top_scope in ("ip", "range", ""):
        # A range is never reduced to its network address; a /32 or /128 still names one host.
        host = single_host_ip(top_value)
        if host:
            return host

    context = alert.get("context", {})
    if isinstance(context, dict):
        context_ip = context.get("source_ip")
        if context_ip and context_ip != "unknown":
            return str(context_ip)

    return _source_ip_from_meta(alert) or "unknown"


def get_alert_scenario(alert: dict) -> str:
    """Return the scenario name, or 'unknown'."""
    return alert.get("scenario", "unknown") or "unknown"


def get_alert_asn(alert: dict) -> str:
    """Extract ASN from alert source, tolerating a malformed/missing source."""
    return str(_alert_source(alert).get("as_number", "") or "")


def get_alert_as_name(alert: dict) -> str:
    """Extract the provider/org name for an alert ASN when available."""
    return str(_alert_source(alert).get("as_name", "") or "").strip()


def get_alert_country(alert: dict) -> str:
    """Extract a country code/name from alert source metadata when available."""
    source = _alert_source(alert)
    for key in ("cn", "country"):
        value = str(source.get(key, "") or "").strip()
        if value:
            return value
    return "unknown"


def _truncate_display(value: str, max_length: int) -> str:
    """Truncate long table values without breaking alignment."""
    if len(value) <= max_length:
        return value
    return value[: max_length - 3] + "..."


def _rank_top_items(values: list[str], limit: int = 10) -> list[tuple[str, int]]:
    """Count and rank values for compact startup overview tables."""
    counts = Counter(value or "unknown" for value in values)
    return counts.most_common(limit)


def build_alert_overview_rows(
    decisions: list[dict], limit: int = 10
) -> list[tuple[int, str, int | None, str, int | None]]:
    """Return aligned rows for the startup overview table."""
    top_countries = _rank_top_items([get_alert_country(alert) for alert in decisions], limit=limit)
    top_patterns = _rank_top_items([get_alert_scenario(alert) for alert in decisions], limit=limit)

    row_count = max(len(top_countries), len(top_patterns))
    rows: list[tuple[int, str, int | None, str, int | None]] = []
    for index in range(row_count):
        country, country_count = top_countries[index] if index < len(top_countries) else ("", None)
        pattern, pattern_count = top_patterns[index] if index < len(top_patterns) else ("", None)
        rows.append((index + 1, country, country_count, pattern, pattern_count))
    return rows


def print_alert_overview_table(decisions: list[dict], limit: int = 10) -> None:
    """Print top source countries and attack patterns for active alerts."""
    rows = build_alert_overview_rows(decisions, limit=limit)
    if not rows:
        return

    country_width = max(
        len("Country"),
        *(len(_truncate_display(country or "", 18)) for _, country, _, _, _ in rows),
    )
    pattern_width = max(
        len("Attack pattern"),
        *(len(_truncate_display(pattern or "", 36)) for _, _, _, pattern, _ in rows),
    )

    print_summary_header("CURRENT ACTIVE REPORTABLE SIGNALS")
    print_config_info(
        f"  {'#':>2}  {'Country':<{country_width}}  {'Count':>5}  {'Attack pattern':<{pattern_width}}  {'Count':>5}"
    )
    print_config_info(f"  {'-' * 2}  {'-' * country_width}  {'-' * 5}  {'-' * pattern_width}  {'-' * 5}")

    for rank, country, country_count, pattern, pattern_count in rows:
        country_display = _truncate_display(country or "", 18)
        pattern_display = _truncate_display(pattern or "", 36)
        print_config_info(
            f"  {rank:>2}  {country_display:<{country_width}}  "
            f"{'' if country_count is None else country_count:>5}  "
            f"{pattern_display:<{pattern_width}}  "
            f"{'' if pattern_count is None else pattern_count:>5}"
        )


def build_whitelisted_asn_rows(
    decisions: list[dict] | None = None,
) -> list[tuple[str, str]]:
    """Return whitelisted ASNs with best-effort provider names for display."""
    whitelisted = _effective_whitelisted_asn()
    if not whitelisted:
        return []

    providers_by_asn = dict.fromkeys(sorted(whitelisted, key=int), "unknown")
    try:
        from app.geoip import lookup_asn_providers

        providers_by_asn.update(lookup_asn_providers(whitelisted))
    except Exception as exc:
        print_debug(f"ASN provider lookup failed: {exc}")

    if not decisions:
        return [(f"AS{asn}", provider) for asn, provider in providers_by_asn.items()]

    for alert in decisions:
        asn = normalize_asn(get_alert_asn(alert))
        if not asn or asn not in providers_by_asn:
            continue
        if providers_by_asn[asn] != "unknown":
            continue

        provider = get_alert_as_name(alert)
        if not provider:
            ip = get_alert_ip(alert)
            try:
                from app.geoip import lookup as geoip_lookup

                geo = geoip_lookup(ip)
                provider = str((geo or {}).get("provider", "") or "").strip()
            except Exception as exc:
                print_debug(f"GeoIP lookup failed for {ip}: {exc}")
                provider = ""

        if provider:
            providers_by_asn[asn] = provider

    return [(f"AS{asn}", provider) for asn, provider in providers_by_asn.items()]


def print_whitelisted_asn_table(decisions: list[dict] | None = None) -> None:
    """Print a whitelist table, using local ASN DB names when available."""
    rows = build_whitelisted_asn_rows(decisions)
    if not rows:
        return
    rows = sorted(rows, key=lambda item: (item[1].casefold(), item[0]))

    asn_width = max(len("ASN"), *(len(asn) for asn, _provider in rows))
    print_debug("Configured whitelisted ASNs:")
    print_debug(f"  {'ASN':<{asn_width}}  Provider")
    print_debug(f"  {'-' * asn_width}  {'-' * 32}")
    for asn, provider in rows:
        print_debug(f"  {asn:<{asn_width}}  {provider}")


def get_alert_confidence(alert: dict) -> float:
    """Extract a confidence/score for dedup tie-breaking, defaulting to 1.0.

    CrowdSec surfaces this (when present) as a top-level field, not inside
    ``source.scope`` (which is a string like "Ip"). We read the real field and
    fall back to 1.0, in which case dedup tie-breaks on the higher alert id.
    """
    for key in ("confidence", "score"):
        value = alert.get(key)
        if value is None:
            continue
        try:
            confidence = float(value)
        except OverflowError, TypeError, ValueError:
            continue
        # float() accepts 'nan'/'inf'. NaN loses every comparison and +inf wins
        # all of them, so a non-finite upstream value would silently distort
        # the subnet dedup tie-break.
        if math.isfinite(confidence):
            return confidence
    return 1.0


def get_subnet_prefix_length(ip: str) -> int:
    """Return the dedup prefix length for the IP's family, or 0 if it is not an IP."""
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.version == 4:
            return IPV4_PREFIX_LENGTH
        return IPV6_PREFIX_LENGTH
    except ValueError, TypeError:
        return 0


def is_valid_public_ip(ip: str, alert_id: int = 0) -> bool:
    """Return True for a globally routable, non-multicast IP.

    Logs a skip message for an internal address.
    """
    if ip == "unknown":
        return False

    try:
        ip_obj = ipaddress.ip_address(ip)
        if not ip_obj.is_global or ip_obj.is_multicast:
            print_internal_ip_skipped(ip, alert_id)
            return False
        return True
    except ValueError, TypeError:
        return False


def _subnet_key(ip: str) -> str | None:
    """Return the dedup subnet of an IP as its network address, or None when it is not deduplicated."""
    prefix_length = get_subnet_prefix_length(ip)
    if prefix_length == 0:
        return None
    try:
        network = ipaddress.ip_network(f"{ip}/{prefix_length}", strict=False)
    except ValueError, TypeError:
        return None
    return f"{network.version}:{network.network_address}"


def add_handled_subnets(
    alert_keys: list[tuple[int, str]], processed: set[tuple[int, str]], handled: set[str]
) -> set[tuple[int, str]]:
    """Extend the processed pairs by every pair whose subnet already has a handled report.

    `handled` holds the recently reported IPs, so a subnet block expires with them.
    """
    handled_subnets = {key for ip in handled if (key := _subnet_key(ip))}
    if not handled_subnets:
        return processed
    return processed | {(alert_id, ip) for alert_id, ip in alert_keys if _subnet_key(ip) in handled_subnets}


def deduplicate_and_filter_alerts(
    decisions: list[dict], processed_alert_ids: set[tuple[int, str]]
) -> tuple[list[dict], int, int, int]:
    """Filter and subnet-deduplicate decisions in one pass.

    Skips invalid IDs, already processed pairs, whitelisted ASNs and non-public
    IPs. Keeps one alert per IPv4 /24 or IPv6 /48 (highest confidence, then
    newest ID).

    Returns:
        Tuple of (
            alerts_to_process,
            invalid_ip_count,
            invalid_alert_id_count,
            whitelisted_count,
        )
    """
    whitelisted_asns = _effective_whitelisted_asn()
    subnet_to_alert: dict[str, dict] = {}
    invalid_ip_count = 0
    invalid_alert_id_count = 0
    whitelisted_count = 0

    for alert in decisions:
        alert_id = get_alert_id(alert)
        ip = get_alert_ip(alert)

        if alert_id is None:
            invalid_alert_id_count += 1
            print_warning(f"Skipping alert with invalid ID for IP {ip}")
            continue

        if (alert_id, ip) in processed_alert_ids:
            continue

        # Skip whitelisted ASNs (normalized to bare digits for a robust match)
        asn = normalize_asn(get_alert_asn(alert))
        if asn and asn in whitelisted_asns:
            print_config_info(f"Skipping whitelisted ASN AS{asn} (Alert {alert_id})")
            whitelisted_count += 1
            continue

        network = _whitelisted_network_for_ip(ip)
        if network:
            print_config_info(f"Skipping whitelisted network {network} (Alert {alert_id})")
            whitelisted_count += 1
            continue

        if not is_valid_public_ip(ip, alert_id):
            invalid_ip_count += 1
            continue

        key = _subnet_key(ip) or ip
        existing_alert = subnet_to_alert.get(key)
        # Prefer higher confidence, then more recent.
        if existing_alert is None or (get_alert_confidence(alert), alert_id) > (
            get_alert_confidence(existing_alert),
            get_alert_id(existing_alert) or 0,
        ):
            subnet_to_alert[key] = alert

    # Keys start with the IP version: IPv4 reports go first, each family in arrival order.
    keys = sorted(subnet_to_alert, key=lambda key: key.partition(":")[0])
    alerts_to_process = [subnet_to_alert[key] for key in keys]

    if alerts_to_process:
        ipv4_count = sum(key.startswith("4:") for key in keys)
        print_config_info(
            f"Deduplicated to {len(keys)} unique subnets ({ipv4_count} IPv4, {len(keys) - ipv4_count} IPv6)"
        )

    return (
        alerts_to_process,
        invalid_ip_count,
        invalid_alert_id_count,
        whitelisted_count,
    )


def sanitize_header_value(value: object) -> str:
    """Normalize header components to a single safe line."""
    return sanitize_header(value) or "unknown"


def send_abuse_report(alert: dict, recipient: str, hostname: str) -> tuple[bool, str | None]:
    """Send abuse report email and return success status with error message."""
    alert_ip = get_alert_ip(alert)
    ip = sanitize_header_value(alert_ip)
    scenario = sanitize_header_value(get_alert_scenario(alert))

    # An unexpected alert shape is caught here, not after the DB claim, which
    # would leave the row permanently in 'pending'. Nothing was sent yet.
    try:
        body = build_mail_body(alert, hostname, alert_ip)
        xarf_attachment = build_xarf_report(alert, hostname, alert_ip)
        xarf_type = sanitize_header_value(json.loads(xarf_attachment).get("type"))
        # Subject layout from the XARF e-mail transport guide, plus the scenario for humans.
        subject = f"XARF Abuse Report - {xarf_type} from {ip} ({scenario})"
    except Exception as e:
        return False, ReportBuildError(f"Failed to build report: {e}")
    # SMTP traffic may have happened, so an escaped error leaves the outcome unknown: never retry it.
    try:
        return send_abuse_mail(
            recipient=recipient,
            subject=subject,
            body=body,
            bcc=BCC,
            xarf_attachment=xarf_attachment,
        )
    except Exception as e:
        return False, UncertainSendError(f"Unexpected error while sending, outcome unknown, not retried: {e}")


def handle_processing_error(alert: dict, error_type: str, error_details: str, processing_time: float) -> ProcessResult:
    """Log a DNS or no-contact error and return the failed ProcessResult."""
    alert_id = get_alert_id(alert)
    ip = get_alert_ip(alert)
    scenario = get_alert_scenario(alert)

    if error_type == "dns_error":
        print_dns_error(ip, error_details, alert_id)
    elif error_type == "no_contact":
        print_no_contact_found(ip, alert_id)

    return ProcessResult(
        success=False,
        alert_id=alert_id,
        ip=ip,
        scenario=scenario,
        error_type=error_type,
        error_details=error_details,
        processing_time=processing_time,
    )


def _sqlite_payload(value: str | None) -> str | None:
    """Report details stored in SQLite: kept by default, dropped in metrics mode.

    With a metrics backend the SQLite row carries control data only (AlertId,
    IPAddress, Status, timestamps) so the claim/finalize at-most-once protocol
    keeps working, while recipient, scenario and error text live solely in the
    time-series backend. Returns '' (or None for optional columns) there.
    """
    if not METRICS_ENABLED:
        return value
    return None if value is None else ""


def build_report_point(
    alert: dict, result: ProcessResult, hostname: str, source_host: str, timestamp: datetime | None = None
) -> str:
    """Line-protocol point for one finalized report."""
    return format_report_line(
        measurement_name(hostname),
        host=source_host,
        alert_id=result.alert_id or 0,
        ip=result.ip,
        scenario=result.scenario,
        status="sent" if result.success else "failed",
        recipient=result.recipient or "",
        error=result.error_details,
        country=get_alert_country(alert),
        as_number=normalize_asn(get_alert_asn(alert)),
        as_name=get_alert_as_name(alert),
        processing_time=result.processing_time,
        timestamp=timestamp,
    )


def _effective_whitelisted_asn() -> frozenset[str]:
    """Manual WHITELISTED_ASN plus the auto-detected own ASN(s)."""
    return WHITELISTED_ASN | auto_whitelisted_asns()


def _whitelisted_network_for_ip(ip: str) -> str:
    """Return the whitelisted network containing ``ip``, or '' when none does."""
    if not WHITELISTED_NETWORKS:
        return ""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    return next((str(network) for network in WHITELISTED_NETWORKS if address in network), "")


def _whitelisted_asn_for_alert(alert: dict, ip: str) -> str:
    """Return the whitelisted ASN matching this alert, or '' when none matches.

    CrowdSec may omit as_number; the local GeoIP ASN database is then the second
    opinion. An unknown ASN stays reportable: failing closed would silence every
    report whenever the GeoIP database is missing.
    """
    whitelisted = _effective_whitelisted_asn()
    if not whitelisted:
        return ""
    candidates = [normalize_asn(get_alert_asn(alert))]
    try:
        from app.geoip import lookup as geoip_lookup

        geo_asn = geoip_lookup(ip).get("asn")
        if geo_asn:
            candidates.append(normalize_asn(geo_asn))
    except Exception as exc:
        print_debug(f"GeoIP ASN check skipped for {ip}: {exc}")
    return next((asn for asn in candidates if asn and asn in whitelisted), "")


def process_single_alert(alert: dict, alert_index: int, total_alerts: int, hostname: str) -> ProcessResult:
    """Run the claim, contact lookup, send and finalize steps for one alert."""
    alert_id = get_alert_id(alert)
    ip = get_alert_ip(alert)
    scenario = get_alert_scenario(alert)

    # Hard safety net: a whitelisted ASN must NEVER trigger a mail, even if it
    # somehow slipped past the upstream filter (e.g. enrichment changed the ASN).
    asn = _whitelisted_asn_for_alert(alert, ip)
    if asn:
        print_config_info(f"Blocked whitelisted ASN AS{asn} before send (Alert {alert_id})")
        return ProcessResult(
            success=False,
            alert_id=alert_id,
            ip=ip,
            scenario=scenario,
            error_type="whitelisted",
        )

    network = _whitelisted_network_for_ip(ip)
    if network:
        print_config_info(f"Blocked whitelisted network {network} before send (Alert {alert_id})")
        return ProcessResult(
            success=False,
            alert_id=alert_id,
            ip=ip,
            scenario=scenario,
            error_type="whitelisted",
        )

    print_processing(alert_index, total_alerts, ip, scenario)
    start_time = time.monotonic()

    # Step 1: Get abuse contact
    try:
        recipient = extract_abuse_contact(ip)
    except (OSError, RuntimeError, TimeoutError, ValueError) as e:
        processing_time = time.monotonic() - start_time
        return handle_processing_error(alert, "dns_error", str(e), processing_time)

    # DNS may return comma-separated multi-address contacts; validate each
    # individually and reassemble, falling back to single-address validation.
    valid_addrs = _split_abuse_contacts(recipient or "")
    if valid_addrs:
        recipient = ",".join(valid_addrs)
    else:
        recipient = _validate_email(recipient)
    if not recipient:
        processing_time = time.monotonic() - start_time
        return handle_processing_error(alert, "no_contact", f"No valid abuse contact for {ip}", processing_time)

    # Step 2: Claim the alert atomically right before sending. This is the
    # idempotency guard: only the claim owner sends, so a crash mid-send or two
    # overlapping runs can never deliver the same report twice.
    if alert_id is None:
        return ProcessResult(
            success=False,
            ip=ip,
            scenario=scenario,
            error_type="invalid_alert_id",
            processing_time=time.monotonic() - start_time,
        )

    try:
        claimed = claim_alert_for_send(alert_id, ip, _sqlite_payload(scenario))
    except Exception as e:
        # A failed claim is a persistence failure, not an idempotent skip.
        # Counting it as db_error keeps the run's exit code honest; swallowing
        # it here would let the container look healthy while nothing was sent.
        # Caught per alert so one bad row does not abort the remaining work.
        return ProcessResult(
            success=False,
            alert_id=alert_id,
            ip=ip,
            scenario=scenario,
            recipient=recipient,
            error_type="database_error",
            error_details=str(e),
            processing_time=time.monotonic() - start_time,
            db_error=True,
        )

    if not claimed:
        processing_time = time.monotonic() - start_time
        print_config_info(f"Skipping Alert {alert_id} for {ip}: already sent or in-flight")
        return ProcessResult(
            success=False,
            alert_id=alert_id,
            ip=ip,
            scenario=scenario,
            recipient=recipient,
            error_type="already_handled",
            processing_time=processing_time,
        )

    # Step 3: Send abuse report
    send_started = time.monotonic()
    success, error_msg = send_abuse_report(alert, recipient, hostname)
    send_seconds = time.monotonic() - send_started
    processing_time = time.monotonic() - start_time

    # Step 4: Persist the outcome (transition out of 'pending')
    db_error = False
    try:
        finalize_alert(
            alert_id,
            _sqlite_payload(recipient),
            ip,
            _sqlite_payload(scenario),
            success,
            None if success or METRICS_ENABLED else error_msg,
            outcome_unknown=isinstance(error_msg, UncertainSendError),
        )
    except Exception as e:
        # The send outcome is already decided; a failed finalize leaves the row
        # 'pending', which is never auto-resent (at-most-once preserved).
        db_error = True
        print_database_error(alert_id, f"Failed to finalize alert after send: {e}")

    # Step 5: Build result
    if success:
        print_mail_sent(recipient, alert_id, processing_time)
        return ProcessResult(
            success=True,
            alert_id=alert_id,
            ip=ip,
            scenario=scenario,
            recipient=recipient,
            processing_time=processing_time,
            send_seconds=send_seconds,
            db_error=db_error,
            finalized=True,
        )
    print_mail_error(recipient, error_msg, alert_id)
    return ProcessResult(
        success=False,
        alert_id=alert_id,
        ip=ip,
        scenario=scenario,
        recipient=recipient,
        error_type="send_error",
        error_details=error_msg,
        processing_time=processing_time,
        send_seconds=send_seconds,
        db_error=db_error,
        finalized=True,
        build_failed=isinstance(error_msg, ReportBuildError),
    )


def pace_after_send(
    pacer: MailPacer,
    result: ProcessResult,
    *,
    remaining: int,
    elapsed_seconds: float,
    interrupt_handler: GracefulInterruptHandler,
) -> None:
    """Feed a finished send to the pacer and wait the derived delay before the next one.

    Only an actual SMTP exchange counts; a failed send is server pushback and lengthens the delay.
    """
    if result.build_failed or not (result.success or result.error_type == "send_error"):
        return
    pacer.record(latency_seconds=result.send_seconds, pushed_back=not result.success)
    delay = pacer.delay(remaining=remaining, elapsed_seconds=elapsed_seconds)
    if delay > 0:
        print_debug(f"Pacing: sleeping {delay:.0f} seconds...")
        # The interruptible variant honors a container stop during the pause instead of blocking until SIGKILL.
        interruptible_sleep(math.ceil(delay), interrupt_handler)


def interruptible_sleep(seconds: int, interrupt_handler: GracefulInterruptHandler) -> None:
    """Sleep in 1-second steps so a shutdown signal is honored promptly."""
    for _ in range(max(0, seconds)):
        if interrupt_handler.interrupted:
            return
        time.sleep(1)


def _print_summary_section(title: str, rows: list[tuple[str, str]]) -> None:
    """Log a summary section as regular INFO lines."""
    print_config_info(f"{title}:")
    label_width = max((len(label) for label, _ in rows), default=0)
    for label, value in rows:
        print_config_info(f"  {label:<{label_width}} : {value}")


def _print_sent_email_summary(mails_sent_details: list[tuple[int, str, str, str]], limit: int = 5) -> None:
    """Log the sent-mail list at DEBUG (the MAIL lines already show each mail)."""
    if not mails_sent_details:
        return

    print_debug(f"Sent emails ({len(mails_sent_details)}):")
    for index, (alert_id, ip, scenario, recipient) in enumerate(mails_sent_details[:limit], start=1):
        print_debug(f"  {index}. Alert #{alert_id} | {ip} | {scenario} | Recipients: {recipient}")

    remaining = len(mails_sent_details) - limit
    if remaining > 0:
        print_debug(f"  ... {remaining} more entr{'y' if remaining == 1 else 'ies'} not shown")


def print_detailed_summary(
    stats: ProcessingStats,
    total_alerts: int,
    unique_alerts: int,
    mails_sent_details: list[tuple[int, str, str, str]],
) -> None:
    """Print the end-of-run summary: overview, results, timing and sent mails."""
    print_config_info("Run summary")

    overview_rows = [
        ("Total alerts from CrowdSec", str(total_alerts)),
        ("Eligible after filtering", str(unique_alerts)),
        ("Already processed", str(stats.already_processed)),
        ("Invalid/internal IPs", str(stats.invalid_ips)),
    ]
    if stats.invalid_alert_ids:
        overview_rows.append(("Invalid alert IDs", str(stats.invalid_alert_ids)))
    if stats.whitelisted_asns:
        overview_rows.append(("Whitelisted ASNs", str(stats.whitelisted_asns)))
    overview_rows.append(("Handled in this run", str(stats.handled_alerts())))
    _print_summary_section("Overview", overview_rows)

    result_rows = [
        ("Emails sent", str(stats.mails_sent)),
        ("No contact found", str(stats.no_contact)),
    ]
    if stats.dns_errors:
        result_rows.append(("DNS errors", str(stats.dns_errors)))
    if stats.send_errors:
        result_rows.append(("Send errors", str(stats.send_errors)))
    if stats.database_errors:
        result_rows.append(("Database errors", str(stats.database_errors)))
    if stats.metrics_errors:
        result_rows.append(("Metrics write errors", str(stats.metrics_errors)))
    if stats.unexpected_errors:
        result_rows.append(("Unexpected errors", str(stats.unexpected_errors)))
    _print_summary_section("Results", result_rows)

    performance_rows = [
        ("Total processing time", f"{stats.elapsed_time():.2f}s"),
        ("Average time per alert", f"{stats.average_processing_time():.2f}s"),
    ]
    _print_summary_section("Performance", performance_rows)

    _print_sent_email_summary(mails_sent_details)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _run_metrics_snapshot(hostname: str) -> int:
    """Export the current CrowdSec decisions without sending abuse mail."""
    if not METRICS_ENABLED:
        return 0
    try:
        decisions = get_crowdsec_decisions(quiet=True, interval_seconds=METRICS_SNAPSHOT_SECONDS)
    except Exception as exc:
        print_error(f"Failed to fetch decisions for metrics: {exc}")
        return 1

    try:
        source_host = get_source_host()
    except (OSError, ValueError) as e:
        print_error(f"Failed to read host hostname for metrics: {e}")
        return 1
    lines: list[str] = []
    for alert in decisions:
        alert_id = get_alert_id(alert)
        if alert_id is None:
            continue
        lines.append(
            format_report_line(
                measurement_name(hostname),
                host=source_host,
                alert_id=alert_id,
                ip=get_alert_ip(alert),
                scenario=get_alert_scenario(alert),
                status="observed",
                recipient="",
                error=None,
                country=get_alert_country(alert),
                as_number=normalize_asn(get_alert_asn(alert)),
                as_name=get_alert_as_name(alert),
                processing_time=0.0,
            )
        )
    try:
        status = write_points(lines, quiet=True)
    except MetricsError as e:
        # A snapshot that was not written is superseded by the next one.
        print_error(str(e))
        return 1
    if status == WriteStatus.WRITTEN_TTL_FAILED:
        print_error("Metrics snapshot was written, but the QuestDB TTL could not be applied")
    return 0 if status == WriteStatus.OK else 1


def _metrics_outbox_is_saturated() -> bool:
    """True when the outbox is within 10% of its row bound.

    The threshold is what turns a deferred batch into a failed run. Below it the
    points are merely waiting and the run is healthy; at it only 10% headroom
    remains, so a new batch may exceed the bound and cause pruning.
    """
    try:
        return count_metric_points() >= int(outbox_limits()[0] * 0.9)
    except (OutboxError, sqlite3.Error) as e:
        print_database_error(0, f"Could not check metrics outbox saturation: {e}")
        return True


def _early_exit_code(stats: ProcessingStats) -> int:
    """Exit code for a run that ends before processing any alert.

    The outbox saturation escalation must hold on these paths too: a backend
    outage does not pause just because there is nothing new to report.
    """
    if stats.metrics_errors:
        return 1
    return 1 if METRICS_ENABLED and _metrics_outbox_is_saturated() else 0


def main() -> int:
    """Run once and record the outcome as control data in SQLite run_state."""
    started_at = _utc_now_iso()
    exit_code = 1
    try:
        exit_code = _run(started_at)
        return exit_code
    finally:
        if _run_state_ready:
            set_run_state(
                {
                    "last_run_finished_at": _utc_now_iso(),
                    "last_run_exit_code": str(exit_code),
                }
            )


# Set once init_db() succeeded so main() never creates a database just to
# record the state of a run that failed before the DB was usable.
_run_state_ready = False


def _run(started_at: str) -> int:
    """Execute one run and return its process exit code (0, 1 or 130)."""
    global _run_state_ready
    _run_state_ready = False
    # Configure logging first so module-level logger.* traces are visible
    # (e.g. in `docker logs`) — otherwise INFO/DEBUG are silently dropped.
    setup_logging(LOG_LEVEL)
    # The snapshot loop starts a process every minute; a banner each time would flood the log.
    if not METRICS_ONLY:
        print_banner(cache_path=DB_PATH.with_name("release_check.json"))

    # Refuse an unsupported QuestDB before any mail, SQLite write or outbox flush.
    if METRICS_BACKEND == "questdb" and not ensure_questdb_version():
        return 1

    # Ensure the DB connection is closed cleanly on every exit path —
    # normal return, early error return, unhandled exception, or SIGTERM.
    atexit.register(close_connection)
    atexit.register(close_outbox)

    with GracefulInterruptHandler() as interrupt_handler:
        if METRICS_ONLY:
            # The metrics-only snapshot never sends mail, so it does not need
            # the reporting identity for QuestDB: measurement_name() ignores
            # `hostname` there and uses QUESTDB_TABLE instead (metrics.py), so
            # calling get_node_ip() would just be a redundant public-IP lookup
            # on every metrics snapshot tick, on top of the one each full run
            # (run_once in entrypoint.sh) already performs. InfluxDB 2.x uses
            # `hostname` as the measurement name, so it still needs the lookup.
            if METRICS_BACKEND == "questdb":
                return _run_metrics_snapshot(HOSTNAME_OVERRIDE.strip())
            return _run_metrics_snapshot(HOSTNAME_OVERRIDE.strip() or get_node_ip())

        # Reporting identity: an explicit HOSTNAME_OVERRIDE wins; otherwise
        # get_node_ip() detects the routable public IP via external services
        # (correct even in Docker/behind NAT, where local detection would only
        # see a private bridge IP like 10.30.0.5).
        hostname = HOSTNAME_OVERRIDE.strip() or get_node_ip()

        stats = ProcessingStats()
        stats.start_time = time.monotonic()

        print_config_info("Starting CrowdSec abuse mail export")
        settings = [
            f"reporting from {hostname}",
            f"DNS resolvers {', '.join(get_active_nameservers()) or 'system'}",
            f"prefix /{IPV4_PREFIX_LENGTH} (IPv4), /{IPV6_PREFIX_LENGTH} (IPv6)",
        ]
        settings.append("adaptive mail pacing")
        if METRICS_ENABLED:
            settings.append(f"metrics backend {METRICS_BACKEND}")
        print_config_info(f"Settings: {'; '.join(settings)}")

        # GeoIP: ensure both DBs are present and fresh before processing.
        # A refresh failure with an already-cached DB is non-fatal (reports
        # still go out, using the stale copy). A first-ever download failure
        # (no cached DB at all) is fatal — the container must not silently
        # run forever without GeoIP enrichment.
        try:
            from app.geoip import ensure_geoip_databases

            _geo_result = ensure_geoip_databases()
            if _geo_result.get("city") and _geo_result.get("asn"):
                print_debug("GeoIP databases ready (City + ASN)")
            else:
                missing = [k for k, v in _geo_result.items() if not v]
                print_log(
                    "WARNING",
                    TAGS["WARNING"],
                    f"GeoIP databases unavailable: {', '.join(missing)} — enrichment skipped",
                )
        except GeoIPUnavailableError as e:
            print_error(f"{e}")
            return 1
        except Exception as e:
            # Also fatal. A refresh failure that still has a usable cached DB is
            # handled inside the GeoIP module and never reaches here, so
            # anything arriving at this point (permission denied on the data
            # dir, a stale lock) means enrichment is genuinely broken. Warning
            # and continuing would bypass the fail-closed contract above.
            print_error(f"GeoIP initialization failed: {e}")
            return 1

        # Deliberately after the GeoIP step: the provider names come from the
        # local ASN MMDB, so printing this with the rest of the configuration
        # above resolved every entry to "unknown" whenever the database was not
        # on disk yet — a cold start without an image baseline, or a run whose
        # first action is to download it.
        detect_own_asns()
        print_whitelisted_asn_table()

        try:
            init_db()
        except Exception as e:
            print_database_error(0, f"Failed to initialize database: {e}")
            return 1
        _run_state_ready = True
        set_run_state({"last_run_started_at": started_at, "metrics_backend": METRICS_BACKEND})

        # Prune records older than DB_RETENTION_DAYS (non-fatal).
        if DB_RETENTION_DAYS > 0:
            try:
                cleanup_old_records(DB_RETENTION_DAYS)
            except Exception as e:
                print_database_error(0, f"DB cleanup failed (non-fatal): {e}")

        # Mark reports left 'pending' by a crashed/killed earlier run as
        # 'unknown_send_state' (non-fatal). They are never retried: SMTP may
        # already have accepted the mail, and at-most-once beats a duplicate.
        try:
            reap_stale_pending(PENDING_REAP_MINUTES)
        except Exception as e:
            print_database_error(0, f"Pending reaper failed (non-fatal): {e}")

        # Lightweight maintenance: ANALYZE calibration + WAL trim.
        run_db_maintenance()

        # Push whatever an earlier run could not deliver, before this run adds to
        # it. Doing it here rather than only at the end means a backend that came
        # back is drained even if this run finds no new alerts to report.
        if METRICS_ENABLED:
            try:
                flush_points()
            except MetricsError as e:
                stats.metrics_errors += 1
                print_error(str(e))

        # Statistics of the retained rows (expired rows and tombstones are not counted), shown once per run.
        try:
            db_stats = get_alert_stats()
            if db_stats.get("total", 0) > 0:
                sent = db_stats["successful"]
                total = db_stats["total"]
                failed = db_stats.get("failed", 0)
                failed_suffix = f" ({failed} failed)" if failed else ""
                print_config_info(f"Historical totals: {sent} mails sent / {total} total reports{failed_suffix}")
        except Exception as e:
            print_database_error(0, f"Failed to display historical totals: {e}")

        # Fetch decisions from CrowdSec.
        # Distinguish a real fetch/parse failure from CrowdSec genuinely having
        # no decisions, so a broken LAPI call is never silently treated as
        # "nothing to report".
        print_config_info("Retrieving alerts with active decisions from CrowdSec LAPI")
        try:
            decisions = get_crowdsec_decisions()
        except CrowdSecFetchError as e:
            print_error(f"Could not fetch CrowdSec decisions: {e}")
            if e.hint:
                print_config_info(f"Hint: {e.hint}")
            return 1
        except Exception as e:
            print_error(f"Unexpected error while fetching CrowdSec decisions: {e}")
            return 1

        if not decisions:
            print_config_info("CrowdSec returned no decisions — nothing to report")
            return _early_exit_code(stats)
        print_debug(f"Retrieved {len(decisions)} alerts from CrowdSec")
        print_alert_overview_table(decisions)

        # Batch check processed reports. Idempotency is per (alert, IP) because
        # one alert can carry several bans (different IPs).
        alert_keys = [
            (alert_id, get_alert_ip(alert)) for alert in decisions if (alert_id := get_alert_id(alert)) is not None
        ]
        processed_alert_ids = add_handled_subnets(alert_keys, batch_check_processed_alerts(alert_keys), handled_ips())
        stats.already_processed = len(processed_alert_ids)

        (
            alerts_to_process,
            invalid_ip_count,
            invalid_alert_id_count,
            whitelisted_count,
        ) = deduplicate_and_filter_alerts(decisions, processed_alert_ids)
        stats.invalid_ips = invalid_ip_count
        stats.invalid_alert_ids = invalid_alert_id_count
        stats.whitelisted_asns = whitelisted_count

        if not alerts_to_process:
            print_config_info("No alerts require processing after filtering")
            print_stat_item("Total alerts", str(len(decisions)))
            print_stat_item("Already processed", str(stats.already_processed))
            print_stat_item("Invalid/internal IPs", str(stats.invalid_ips))
            if stats.invalid_alert_ids:
                print_stat_item("Invalid alert IDs", str(stats.invalid_alert_ids))
            if stats.whitelisted_asns:
                print_stat_item("Whitelisted ASNs", str(stats.whitelisted_asns))
            print_config_info("Processing completed successfully!")
            return _early_exit_code(stats)

        print_config_info(f"After filtering: {len(alerts_to_process)} alerts require processing")

        # Mails are paced by what the SMTP server shows (latency, refusals) within the run interval
        mails_sent_details: list[tuple[int, str, str, str]] = []
        metric_lines: list[str] = []
        total_to_process = len(alerts_to_process)
        pacer = MailPacer(RUN_INTERVAL_SECONDS)
        send_phase_started = time.monotonic()
        # Read before the first send: an unreadable host name must not stop the run after a mail went out.
        source_host: str | None = None
        if METRICS_ENABLED:
            try:
                source_host = get_source_host()
            except (OSError, ValueError) as e:
                stats.metrics_errors += 1
                print_error(f"Failed to read host hostname for metrics, no report points this run: {e}")
        # Whatever ends this block, the points of already-sent mails reach the outbox (see the finally below).
        try:
            try:
                for processed, alert in enumerate(alerts_to_process, start=1):
                    if interrupt_handler.interrupted:
                        print_config_info("Interrupt received, stopping processing")
                        break
                    result = process_single_alert(alert, processed, total_to_process, hostname)
                    stats.total_processing_time += result.processing_time
                    if source_host is not None and result.finalized:
                        try:
                            metric_lines.append(build_report_point(alert, result, hostname, source_host))
                        except (OSError, TypeError, ValueError) as e:
                            stats.metrics_errors += 1
                            print_error(f"Alert {result.alert_id or 0}: Failed to build metrics point: {e}")
                    # Update statistics for real-time display
                    if result.success and result.recipient:
                        mails_sent_details.append((result.alert_id, result.ip, result.scenario, result.recipient))
                        stats.mails_sent += 1
                    elif result.error_type == "no_contact":
                        stats.no_contact += 1
                    elif result.error_type == "dns_error":
                        stats.dns_errors += 1
                    elif result.error_type == "send_error":
                        stats.send_errors += 1
                    elif result.error_type == "whitelisted":
                        stats.whitelisted_asns += 1
                    elif result.error_type == "already_handled":
                        stats.already_processed += 1
                    if result.db_error:
                        stats.database_errors += 1
                    pace_after_send(
                        pacer,
                        result,
                        remaining=total_to_process - processed,
                        elapsed_seconds=time.monotonic() - send_phase_started,
                        interrupt_handler=interrupt_handler,
                    )
            except Exception as e:
                # Stop at the first unexpected error: sent mails must still reach the flush below.
                stats.unexpected_errors += 1
                print_error(f"Unexpected error while processing alerts, stopping: {e}")
            # One batch write per run, also after an interrupt so already-sent
            # reports are not held back. The points are spooled first, so a failed
            # write defers them to the next run instead of losing them, which
            # matters because in metrics mode the report details are stored nowhere
            # else. A deferred batch is a warning, not a run failure; the outbox
            # bounds decide when a prolonged outage becomes one
            # (see _metrics_outbox_is_saturated).
            flushed = True
            if METRICS_ENABLED:
                try:
                    batch = metric_lines[:]
                    metric_lines.clear()
                    flushed = flush_points(batch)
                except MetricsError as e:
                    # Lost or pruned points, a failed QuestDB dedup gate (rows stay
                    # in the outbox) or a failed TTL: none may exit 0.
                    stats.metrics_errors += 1
                    print_error(str(e))
            if not flushed:
                print_log(
                    "WARNING",
                    TAGS["WARNING"],
                    f"Metrics points are queued for the next run ({METRICS_BACKEND} unreachable); mails were sent",
                )
                # Escalate only once the spool is close to its bound, i.e. when the
                # next prune would start discarding points for real. A single
                # unreachable-backend run is recoverable and must not flip the
                # container unhealthy.
                if _metrics_outbox_is_saturated():
                    stats.metrics_errors += 1
        finally:
            # Left over only when the block was left by a non-Exception exit.
            if metric_lines:
                spool_metric_points(metric_lines)
        print_detailed_summary(stats, len(decisions), len(alerts_to_process), mails_sent_details)

        error_count = stats.total_errors()
        status = "with warnings" if error_count > 0 else "successfully"
        if interrupt_handler.interrupted:
            status = "interrupted"

        print_config_info(f"Processing completed {status}!")

        # Exit code reflects run-level outcome so the orchestrator and the
        # entrypoint heartbeat can distinguish a healthy run from a failed one.
        # Per-report send/DNS errors are expected, transient, and retried next
        # run (greylisting, temporary DNS) — they must NOT fail the run or they
        # would wrongly flip the container unhealthy. Database errors indicate a
        # real persistence problem (disk full, locked DB) and are surfaced.
        if interrupt_handler.interrupted:
            return 130
        if stats.database_errors or stats.metrics_errors or stats.unexpected_errors:
            return 1
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
