#!/usr/bin/env python3
#
# crowdsec-abuse-reporter/app/crowdsec.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""
CrowdSec integration module for fetching alerts and decisions.

This module handles:
- Binding the shared LAPI client to the settings (fetch, enrichment, failure policy)
- Decision derivation from active alerts
- Context extraction and merging
- Node IP detection

Note on logging: This module uses Python's logging framework internally
for detailed debug/error traces. User-facing output uses print_* functions
from app.logger. This separation is intentional - API/debug traces vs.
user-facing logs.
"""

import ipaddress
import json
import logging
import time
from typing import Any

from gillbates_crowdsec_lapi_client import (
    CrowdSecFetchError,
    CrowdSecIncompleteFetchError,
    LapiClient,
    resolve_credentials,
)
from gillbates_public_ip import FAMILIES, LogSink, PublicIPDetector, local_address

from .adaptive import LAPI_PROBE_TIMEOUT, detail_limit, lapi_timeout
from .config import (
    CROWDSEC_LAPI_CREDENTIALS_PATH,
    CROWDSEC_LAPI_MACHINE_ID,
    CROWDSEC_LAPI_PASSWORD,
    CROWDSEC_LAPI_URL,
    CROWDSEC_LAPI_VALIDATE_CERTIFICATE,
    RUN_INTERVAL_SECONDS,
)

logger = logging.getLogger(__name__)

LAPI_CREDENTIALS_HINT = (
    "Use `docker exec -it <your crowdsec container name> "
    "cat /etc/crowdsec/local_api_credentials.yaml` to inspect the generated "
    "credentials, then copy `login` to `CROWDSEC_LAPI_MACHINE_ID` and "
    "`password` to `CROWDSEC_LAPI_PASSWORD`."
)


def _format_lapi_auth_hint() -> str:
    """Return a short operator hint for broken or missing LAPI credentials."""
    return (
        "Verify that `CROWDSEC_LAPI_MACHINE_ID` and `CROWDSEC_LAPI_PASSWORD` "
        "match the CrowdSec watcher credentials. " + LAPI_CREDENTIALS_HINT
    )


def _build_lapi_client(timeout: float = LAPI_PROBE_TIMEOUT) -> LapiClient:
    """Create the LAPI client from the reporter's settings and CrowdSec's credentials file."""
    credentials = resolve_credentials(
        url=CROWDSEC_LAPI_URL,
        machine_id=CROWDSEC_LAPI_MACHINE_ID,
        password=CROWDSEC_LAPI_PASSWORD,
        credentials_file=CROWDSEC_LAPI_CREDENTIALS_PATH,
    )
    return LapiClient(
        credentials,
        timeout=timeout,
        verify=CROWDSEC_LAPI_VALIDATE_CERTIFICATE,
        auth_hint=_format_lapi_auth_hint(),
    )


def _measure_lapi_rtt() -> float:
    """Return the LAPI login round trip in seconds; a failed login raises like any other LAPI call."""
    with _build_lapi_client() as probe:
        started = time.monotonic()
        probe.login()
        return time.monotonic() - started


def _fetch_lapi_alerts() -> list[dict[str, Any]]:
    """Fetch active alerts, enriched with event detail.

    The request timeout and the cap on detail requests follow the measured login round trip.
    A fetch that hits the ceiling still yields the alerts retrieved so far: a partial
    report run beats none. Missing details keep the summary alert.
    """
    rtt = _measure_lapi_rtt()
    with _build_lapi_client(lapi_timeout(rtt)) as client:
        try:
            alerts = client.fetch_alerts({"has_active_decision": "true"})
        except CrowdSecIncompleteFetchError as e:
            logger.warning(f"{e}; further active alerts may be missing from this run")
            alerts = e.alerts

        enriched = client.fetch_alert_details(alerts, limit=detail_limit(RUN_INTERVAL_SECONDS, rtt))
        if enriched.failed or enriched.skipped:
            logger.warning(f"Alert detail missing for {enriched.failed} failed and {enriched.skipped} skipped alert(s)")
        if enriched.fetched:
            logger.debug(f"Fetched full detail for {enriched.fetched} alert(s)")
        return enriched.alerts


def _normalize_ip(value: Any) -> str | None:
    """Return a canonical single-host IP from a decision value, else None.

    Decision values are untrusted external input and may be a bare IP, a CIDR
    range ("1.2.3.0/24"), or malformed. Only a single host is a valid report
    subject: collapsing a range to its network address would attribute the whole
    range's activity to one address, which is usually a different party than the
    one actually banned. Ranges therefore yield None and are skipped upstream.
    Single-host prefixes (/32, /128) are accepted — they denote one address.
    """
    if not value:
        return None
    try:
        network = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        return None
    if network.num_addresses != 1:
        return None
    return str(network.network_address)


def get_node_ip() -> str:
    """Return the reporting identity: the routable public IP, else the local source address, else 'unknown'.

    The local fallback (no public address found) may be a private bridge IP.
    """
    sink = LogSink(debug=logger.debug, info=logger.info, warning=logger.warning)
    found = PublicIPDetector(log=sink).detect_all()
    for result in (found.ipv4, found.ipv6):
        if result.address:
            logger.info(f"Detected public IP: {result.address}")
            return result.address
    logger.warning("Public IP detection failed; falling back to local source address (may be a private address)")

    for family in FAMILIES:
        try:
            return local_address(family)
        except OSError:
            continue
    logger.warning("No local source address found, using 'unknown'")
    return "unknown"


def check_lapi_health() -> bool:
    """Lightweight LAPI connectivity check (login only, no data fetch).

    Returns True when the LAPI is reachable and credentials are accepted.
    Used by the `python -m app.heartbeat` liveness probe.

    The cause is logged so an outage, bad credentials, TLS misconfig, or a code
    defect can be told apart in production instead of all collapsing to False.
    """
    try:
        with _build_lapi_client() as client:
            client.login()
        return True
    except CrowdSecFetchError as e:
        logger.warning("LAPI health check failed: %s", e)
        return False
    except Exception:
        logger.exception("Unexpected LAPI health check failure")
        return False


def get_crowdsec_alerts(*, quiet: bool = False) -> list[dict[str, Any]]:
    """Fetch active CrowdSec alerts through the Local API; `quiet` logs the summary at DEBUG."""
    started = time.monotonic()
    alerts = _fetch_lapi_alerts()
    logger.log(
        logging.DEBUG if quiet else logging.INFO,
        f"Retrieved {len(alerts)} alerts from CrowdSec LAPI in {time.monotonic() - started:.1f}s",
    )
    return alerts


def _parse_meta_data(meta_list: list[dict[str, Any]]) -> dict[str, Any]:
    """Turn a list of {key, value} items into a dict.

    String values that look like a JSON array or object are decoded.
    """
    result = {}
    if not isinstance(meta_list, list):
        return result

    for meta_item in meta_list:
        if isinstance(meta_item, dict) and "key" in meta_item and "value" in meta_item:
            key = meta_item["key"]
            value = meta_item["value"]

            if isinstance(value, str):
                value = value.strip()
                if value.startswith(("[", "{")) and value.endswith(("]", "}")):
                    try:
                        parsed_value = json.loads(value)
                        result[key] = parsed_value
                        continue
                    except json.JSONDecodeError:
                        pass

            result[key] = value

    return result


def _extract_context_from_alert(alert: dict[str, Any]) -> dict[str, Any]:
    """Merge each event's parsed meta and 'extra' data into one context dict.

    Later events override earlier ones on key collisions.
    """
    context_data = {}

    if "events" in alert and isinstance(alert["events"], list):
        for event in alert["events"]:
            if not isinstance(event, dict):
                continue
            if "meta" in event and isinstance(event["meta"], list):
                meta_dict = _parse_meta_data(event["meta"])
                if meta_dict:
                    context_data.update(meta_dict)

            if "extra" in event and isinstance(event["extra"], dict) and event["extra"]:
                context_data.update(event["extra"])

    return context_data


def _source_ip_from_meta(alert: dict[str, Any]) -> str | None:
    """Look up a "source_ip" key in top-level meta, then in each event's meta.

    Shared by `_extract_source_ip_from_alert_payload` here and `get_alert_ip`
    in `main.py`, which both fall back to this same walk after their own
    (differing) top-level checks.
    """
    meta = alert.get("meta", [])
    if isinstance(meta, list):
        for item in meta:
            if isinstance(item, dict) and item.get("key") == "source_ip" and item.get("value"):
                return str(item["value"])

    events = alert.get("events", [])
    if isinstance(events, list):
        for event in events:
            if not isinstance(event, dict):
                continue
            event_meta = event.get("meta", [])
            if not isinstance(event_meta, list):
                continue
            for item in event_meta:
                if isinstance(item, dict) and item.get("key") == "source_ip" and item.get("value"):
                    return str(item["value"])

    return None


def _extract_source_ip_from_alert_payload(alert: dict[str, Any]) -> str | None:
    """Extract the best-effort source IP from a raw alert payload."""
    source = alert.get("source", {})
    if isinstance(source, dict):
        ip = source.get("ip")
        if ip:
            return str(ip)

        value = source.get("value")
        scope = str(source.get("scope", "")).lower()
        if value and scope == "ip":
            return str(value)

    context = alert.get("context", {})
    if isinstance(context, dict):
        context_ip = context.get("source_ip")
        if context_ip:
            return str(context_ip)

    return _source_ip_from_meta(alert)


def get_crowdsec_decisions(*, quiet: bool = False) -> list[dict[str, Any]]:
    """Derive reportable decisions from alerts with active decisions.

    Returns one enriched decision per non-CAPI ban, so a multi-IP alert yields
    several entries.
    """
    level = logging.DEBUG if quiet else logging.INFO
    alerts = get_crowdsec_alerts(quiet=quiet)
    if not alerts:
        logger.info("CrowdSec returned no alerts with active decisions")
        return []

    decisions: list[dict[str, Any]] = []
    capi_skipped = 0
    for alert in alerts:
        raw_decisions = alert.get("decisions")
        active_decisions = (
            [decision for decision in raw_decisions if isinstance(decision, dict)]
            if isinstance(raw_decisions, list)
            else []
        )
        if not active_decisions:
            continue

        source = alert.get("source", {})
        context = _extract_context_from_alert(alert)
        source_ip = _extract_source_ip_from_alert_payload(alert)
        alert_id = alert.get("id")

        # One report per abusive IP: a single alert can bundle several bans
        # (e.g. CAPI community-blocklist syncs carry hundreds of IPs), so we
        # emit a separate reportable decision per ban instead of grouping the
        # whole list into one mail. Bans pulled from the community (origin CAPI)
        # are not our own observations, so we never report them upstream.
        for ban in active_decisions:
            if str(ban.get("origin", "")).strip().upper() == "CAPI":
                capi_skipped += 1
                continue

            decision = ban.copy()
            # The report body shows only this ban / this IP.
            decision["decisions"] = [ban]
            decision.setdefault("scenario", alert.get("scenario", "unknown"))
            decision.setdefault("origin", "crowdsec")

            # Anchor the source on THIS ban's IP. Using the alert-level source
            # for every ban would mislabel each report with the alert's
            # representative IP in a multi-IP alert.
            ban_source = source.copy() if isinstance(source, dict) else {}
            ban_value = ban.get("value")
            ban_ip = _normalize_ip(ban_value)
            if ban_ip:
                decision.setdefault("value", ban_value)
                decision.setdefault("scope", ban.get("scope") or "Ip")
                ban_source["value"] = ban_value
                ban_source["ip"] = ban_ip
                ban_source.setdefault("scope", ban.get("scope") or "Ip")
            else:
                # No single-host ban value (malformed, or a Range like
                # 1.2.3.0/24) — fall back to the alert-level source IP, which is
                # the address actually observed, but only if it validates. The
                # ban's own CIDR must not stay on the decision: downstream
                # consumers would collapse it back to a single address.
                decision.pop("value", None)
                decision.pop("scope", None)
                ban_source.pop("value", None)
                normalized_source_ip = _normalize_ip(source_ip)
                if normalized_source_ip:
                    if not ban_source.get("ip"):
                        ban_source["ip"] = normalized_source_ip
                    ban_source["value"] = normalized_source_ip
                    if not ban_source.get("scope"):
                        ban_source["scope"] = "Ip"
            decision["source"] = ban_source

            # Keep the originating alert id for display/reference. Idempotency
            # is per (alert id, IP) in the DB, so reports from one alert do not
            # collide despite sharing this id.
            if alert_id is not None:
                decision["alert_id"] = alert_id
                decision["alert_ids"] = [alert_id]

            if context:
                decision["context"] = context

            decision["message"] = alert.get("message", "")
            decision["events_count"] = alert.get("events_count", 0)
            decision["created_at"] = alert.get("created_at")
            decision["start_at"] = alert.get("start_at")
            decision["stop_at"] = alert.get("stop_at")
            decision["meta"] = alert.get("meta", [])
            events = alert.get("events")
            decision["events"] = events if isinstance(events, list) else []

            decisions.append(decision)

    if capi_skipped:
        logger.log(level, f"Skipped {capi_skipped} CAPI (community) bans — not reported")

    logger.log(level, f"Derived {len(decisions)} reportable decisions from {len(alerts)} active alerts")
    return decisions
