#!/usr/bin/env python3
#
# crowdsec-abuse-reporter/app/autowhitelist.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""AUTOWHITELIST: whitelist the ASN(s) of the host's own public IP so the host does not report itself."""

import logging
import time
from dataclasses import dataclass

from gillbates_public_ip import FAMILIES, LogSink, PublicIPDetector

from app.config import AUTOWHITELIST, AUTOWHITELIST_INTERVAL, normalize_asn
from app.geoip import lookup
from app.logger import print_config_info, print_warning

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class _Entry:
    ip: str
    asn: str


# Per family, the last known address and its ASN; one run is one process, so a new run starts empty.
_entries: dict[str, _Entry] = {}
_checked_at: float | None = None


def _now() -> float:
    return time.monotonic()


def auto_whitelisted_asns() -> frozenset[str]:
    """Return the own ASNs as bare digits, re-checking when the interval has elapsed.

    Empty until `detect_own_asns()` ran, so callers never trigger the first network lookup.
    """
    if AUTOWHITELIST and _checked_at is not None and _now() - _checked_at >= AUTOWHITELIST_INTERVAL:
        _refresh()
    return frozenset(entry.asn for entry in _entries.values())


def detect_own_asns() -> frozenset[str]:
    """Run the first detection of this process and return the own ASNs; never raises."""
    if not AUTOWHITELIST:
        return frozenset()
    _refresh()
    if not _entries:
        print_warning("AUTOWHITELIST: own ASN could not be determined; only WHITELISTED_ASN applies")
    return frozenset(entry.asn for entry in _entries.values())


def _refresh() -> None:
    """Re-detect the public IPs and re-resolve their ASN; never raises."""
    global _checked_at
    try:
        _update_entries()
    except Exception as exc:
        print_warning(f"AUTOWHITELIST: re-check failed ({exc}); keeping the last known ASN")
    finally:
        # Counted from the end, so a slow detection cannot shorten the pause before the next one.
        _checked_at = _now()


def _update_entries() -> None:
    try:
        quiet = LogSink(debug=logger.debug, info=logger.debug, warning=logger.debug)
        detector = PublicIPDetector(log=quiet)
        found = detector.detect_all()
    except Exception as exc:
        print_warning(f"AUTOWHITELIST: public IP detection failed ({exc}); keeping the last known ASN")
        return

    for family in FAMILIES:
        try:
            _update_family(family, getattr(found, family))
        except Exception as exc:
            print_warning(f"AUTOWHITELIST: {family} check failed ({exc}); keeping the last known ASN")


def _update_family(family: str, result) -> None:
    previous = _entries.get(family)
    if not result.address:
        logger.debug("AUTOWHITELIST: no public %s address (%s)", family, result.error)
        if previous:
            print_warning(
                f"AUTOWHITELIST: public {family} address not detected ({result.error}); keeping AS{previous.asn}"
            )
        return
    # The ASN is resolved on every check: the GeoIP database can change while the address stays.
    try:
        geo = lookup(result.address) or {}
        asn = normalize_asn(geo.get("asn") or "")
    except Exception as exc:
        print_warning(f"AUTOWHITELIST: ASN lookup for {result.address} failed ({exc}); keeping the last known ASN")
        return
    if not asn:
        # A confirmed lookup without an ASN no longer vouches for the old entry of this family.
        if _entries.pop(family, None):
            print_warning(
                f"AUTOWHITELIST: no ASN known for own address {result.address}; AS{previous.asn} no longer whitelisted"
            )
        else:
            print_warning(f"AUTOWHITELIST: no ASN known for own address {result.address}")
        return
    entry = _Entry(result.address, asn)
    if previous == entry:
        return
    _entries[family] = entry
    provider = geo.get("provider") or "unknown provider"
    if previous and previous.asn != asn:
        print_config_info(f"AUTOWHITELIST: own ASN changed AS{previous.asn} -> AS{asn} ({result.address}, {provider})")
    else:
        print_config_info(f"AUTOWHITELIST: own ASN AS{asn} whitelisted ({result.address}, {provider})")
