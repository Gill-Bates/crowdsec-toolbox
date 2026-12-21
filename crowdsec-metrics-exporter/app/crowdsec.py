#!/usr/bin/env python3
#
# crowdsec-metrics-exporter/app/crowdsec.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""
CrowdSec integration module.

Fetches alerts from the CrowdSec Local API (LAPI) through `gillbates-crowdsec-lapi-client`:
credentials, watcher login, retries and the escalating alert fetch live there. This module
binds it to the exporter's settings and its failure policy. No Docker socket is needed, which
would be equivalent to root on the host.
"""

import socket
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from gillbates_crowdsec_lapi_client import (
    DEFAULT_ALERT_LIMIT,
    MAX_ALERT_FETCH_LIMIT,
    CrowdSecFetchError,
    CrowdSecIncompleteFetchError,
    LapiClient,
    parse_record_id,
    resolve_credentials,
)

from .config import (
    CROWDSEC_LAPI_CREDENTIALS_PATH,
    CROWDSEC_LAPI_MACHINE_ID,
    CROWDSEC_LAPI_PASSWORD,
    CROWDSEC_LAPI_TIMEOUTS,
    CROWDSEC_LAPI_URL,
    CROWDSEC_LAPI_VALIDATE_CERTIFICATE,
    HOSTNAME_OVERRIDE,
)
from .logger import print_info, print_success, print_warning

__all__ = [
    "MAX_ALERT_FETCH_LIMIT",
    "CrowdSecFetchError",
    "CrowdSecIncompleteFetchError",
    "get_abuse_contact",
    "get_crowdsec_alerts",
    "get_crowdsec_decisions",
    "get_hostname",
    "parse_record_id",
    "short_scenario",
]


HOST_HOSTNAME_PATH = Path("/run/host/hostname")

# The client multiplies the limit until a response is shorter than it, so the start only saves round trips.
START_ALERT_LIMIT = DEFAULT_ALERT_LIMIT

LAPI_CREDENTIALS_HINT = (
    "Use `docker exec -it <your crowdsec container name> "
    "cat /etc/crowdsec/local_api_credentials.yaml` to inspect the generated "
    "credentials, then copy `login` to `CROWDSEC_LAPI_MACHINE_ID` and "
    "`password` to `CROWDSEC_LAPI_PASSWORD`."
)


def get_hostname() -> str:
    """Return the configured or mounted host name, falling back for direct runs."""
    override = HOSTNAME_OVERRIDE.strip()
    if override:
        if any(char in override for char in "\r\n\x00"):
            raise ValueError("HOSTNAME_OVERRIDE contains invalid control characters (CR/LF/NUL)")
        return override
    try:
        hostname = HOST_HOSTNAME_PATH.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return socket.gethostname()
    if not hostname or any(char in hostname for char in "\r\n\x00"):
        raise ValueError(f"Host hostname file is invalid: {HOST_HOSTNAME_PATH}")
    return hostname


def _format_lapi_auth_hint() -> str:
    """Return a short operator hint for broken or missing LAPI credentials."""
    return (
        "Verify that `CROWDSEC_LAPI_MACHINE_ID` and `CROWDSEC_LAPI_PASSWORD` "
        "match the CrowdSec watcher credentials. " + LAPI_CREDENTIALS_HINT
    )


def _build_lapi_client(timeout: float) -> LapiClient:
    """Create the LAPI client from the exporter's settings and CrowdSec's credentials file."""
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


def _is_timeout(error: BaseException) -> bool:
    """Whether the failure, or one of its causes, is a transport timeout."""
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if any(cls.__name__ == "TimeoutException" for cls in type(current).__mro__):
            return True
        current = current.__cause__ or current.__context__
    return False


def _with_adaptive_timeout[T](operation: Callable[[LapiClient], T]) -> T:
    """Run `operation` with the shortest timeout and raise it only after the LAPI timed out.

    The ladder comes from the run interval (`derived.lapi_timeouts`). An incomplete fetch and any
    failure other than a timeout are final: a longer timeout would not change them.
    """
    last = len(CROWDSEC_LAPI_TIMEOUTS) - 1
    for rung, timeout in enumerate(CROWDSEC_LAPI_TIMEOUTS):
        try:
            with _build_lapi_client(timeout) as client:
                return operation(client)
        except CrowdSecIncompleteFetchError:
            raise
        except CrowdSecFetchError as e:
            if rung == last or not _is_timeout(e):
                raise
            print_warning(
                f"LAPI did not answer within {timeout:g}s; retrying with {CROWDSEC_LAPI_TIMEOUTS[rung + 1]:g}s"
            )
    raise AssertionError("the timeout ladder is never empty")


def _fetch_all_alerts(client: LapiClient, params: dict[str, str]) -> list[dict[str, Any]]:
    """Fetch alerts; the client raises its limit until the response is provably complete."""
    return client.fetch_alerts(params, limit=START_ALERT_LIMIT, ceiling=MAX_ALERT_FETCH_LIMIT)


def get_crowdsec_decisions() -> list[dict[str, Any]]:
    """Return alerts that currently carry an active decision.

    These are the alert objects behind the active decisions, carrying `id`,
    `source`, `events_count`, `scenario`, `message` and `start_at`, which
    `main.py` maps to points.

    Raises:
        CrowdSecIncompleteFetchError: the fetch ceiling was reached; carries the
            alerts retrieved so far.
        CrowdSecFetchError: authentication, transport or payload failure. An
            empty list is a successful run with nothing to export.
    """
    print_info("Retrieving alerts with active decisions from CrowdSec LAPI")
    started = time.monotonic()
    params = {"has_active_decision": "true"}
    alerts = _with_adaptive_timeout(lambda client: _fetch_all_alerts(client, params))
    print_success(f"Retrieved {len(alerts)} alerts from CrowdSec LAPI in {time.monotonic() - started:.1f}s")
    return alerts


def get_crowdsec_alerts(since: str) -> list[dict[str, Any]]:
    """Return alerts from the given window, including their events.

    Whether GET /v1/alerts already embeds `events[]` depends on the CrowdSec
    version, so alerts that arrive without events are enriched individually via
    GET /v1/alerts/{id}. That fallback is what the per-event export needs: the
    request details (`http_path`, `target_user`, ...) live in the event meta.

    Args:
        since: Duration understood by the LAPI, e.g. "30m"

    Raises:
        CrowdSecIncompleteFetchError: the fetch ceiling was reached or some event
            details could not be fetched; carries all alerts retrieved so far.
        CrowdSecFetchError: authentication, transport or payload failure.
    """
    print_info(f"Retrieving alerts with events from CrowdSec LAPI (since {since})")
    started = time.monotonic()
    params = {"since": since}

    def fetch(client: LapiClient) -> Any:
        # Local to each attempt, so a timeout retry does not inherit problems of the abandoned attempt.
        problems: list[str] = []
        try:
            alerts = _fetch_all_alerts(client, params)
        except CrowdSecIncompleteFetchError as e:
            alerts = e.alerts
            problems.append(str(e))
        return alerts, client.fetch_alert_details(alerts), problems

    alerts, enriched, problems = _with_adaptive_timeout(fetch)
    if enriched.fetched:
        print_info(f"Fetched event detail for {enriched.fetched} of {len(alerts)} alerts")
    if enriched.failed:
        problems.append(f"Event detail missing for {enriched.failed} of {len(alerts)} alerts")
    if problems:
        raise CrowdSecIncompleteFetchError("; ".join(problems), enriched.alerts)
    print_success(f"Retrieved {len(enriched.alerts)} alerts from CrowdSec LAPI in {time.monotonic() - started:.1f}s")
    return enriched.alerts


def short_scenario(raw: object) -> str | None:
    """Last path segment of a scenario name ("" when absent), or None when the value is not text."""
    if raw is None:
        return ""
    return raw.split("/")[-1] if isinstance(raw, str) else None


def get_abuse_contact(ip_address: str) -> str:  # noqa: ARG001 placeholder lookup, signature kept for the real one
    """Return a placeholder abuse contact; to be replaced by a real RDAP/WHOIS lookup."""
    return "abuse@example.com"
