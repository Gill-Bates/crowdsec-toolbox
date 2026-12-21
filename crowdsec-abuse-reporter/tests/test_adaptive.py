#!/usr/bin/env python3
#
# crowdsec-abuse-reporter/tests/test_adaptive.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Bounds and direction of the values derived at runtime instead of set by the operator."""

import itertools
import unittest
from typing import ClassVar

from app import adaptive

RTTS = (0.0, 0.001, 0.05, 0.5, 2.0, 10.0, 100.0)
INTERVALS = (60, 3600, 21600, 86400 * 7)


class DerivedValueTest(unittest.TestCase):
    def test_lapi_timeout_grows_with_the_round_trip_within_bounds(self):
        values = [adaptive.lapi_timeout(rtt) for rtt in RTTS]
        self.assertEqual(values, sorted(values))
        self.assertTrue(all(10.0 <= v <= 120.0 for v in values))
        self.assertGreater(values[-1], values[0])

    def test_lapi_timeout_without_a_usable_measurement_uses_the_probe_timeout(self):
        for bad in (None, float("nan"), float("inf"), -1.0):
            with self.subTest(rtt=bad):
                self.assertEqual(adaptive.lapi_timeout(bad), adaptive.LAPI_PROBE_TIMEOUT)

    def test_detail_limit_shrinks_with_latency_and_grows_with_the_interval(self):
        for interval in INTERVALS:
            limits = [adaptive.detail_limit(interval, rtt) for rtt in RTTS]
            self.assertEqual(limits, sorted(limits, reverse=True))
            self.assertTrue(all(100 <= v <= 10_000 for v in limits))
        for rtt in RTTS:
            limits = [adaptive.detail_limit(interval, rtt) for interval in INTERVALS]
            self.assertEqual(limits, sorted(limits))

    def test_autowhitelist_interval_scales_with_the_run_interval_within_bounds(self):
        values = [adaptive.autowhitelist_interval(i) for i in INTERVALS]
        self.assertEqual(values, sorted(values))
        self.assertTrue(all(300 <= v <= 3600 for v in values))
        self.assertEqual(adaptive.autowhitelist_interval(21600), 3600)

    def test_pending_reap_exceeds_the_worst_case_send_with_a_margin(self):
        for timeout, retries in itertools.product((5, 30, 120), (1, 3, 6)):
            with self.subTest(timeout=timeout, retries=retries):
                worst = adaptive.worst_case_send_seconds(
                    timeout=timeout, max_retries=retries, retry_delay=5.0, backoff=1.5, max_delay=300.0
                )
                self.assertGreaterEqual(adaptive.pending_reap_minutes(worst) * 60, 2 * worst)

    def test_retention_prefers_the_explicit_value_then_the_ttl(self):
        self.assertEqual(adaptive.retention_days(0, 90), 0)
        self.assertEqual(adaptive.retention_days(10, None), 10)
        self.assertEqual(adaptive.retention_days(None, 90), 90)
        self.assertEqual(adaptive.retention_days(None, 1), 30)
        self.assertEqual(adaptive.retention_days(None, None), 365)

    def test_run_interval_follows_the_entrypoint_variables(self):
        self.assertEqual(adaptive.run_interval_seconds({"RUN_EVERY_HOUR": "6", "RUN_INTERVAL": "60"}), 21600)
        self.assertEqual(adaptive.run_interval_seconds({"RUN_INTERVAL": "900"}), 900)
        for env in ({}, {"RUN_INTERVAL": "x"}, {"RUN_EVERY_HOUR": "0"}, {"RUN_EVERY_HOUR": "²"}):
            with self.subTest(env=env):
                self.assertEqual(adaptive.run_interval_seconds(env), adaptive.DEFAULT_RUN_INTERVAL_SECONDS)


class MailPacerTest(unittest.TestCase):
    def test_delay_follows_latency_within_bounds(self):
        delays = []
        for latency in (0.01, 1.0, 5.0, 60.0):
            pacer = adaptive.MailPacer(86400)
            pacer.record(latency_seconds=latency, pushed_back=False)
            delays.append(pacer.delay(remaining=10, elapsed_seconds=0))
        self.assertEqual(delays, sorted(delays))
        self.assertTrue(all(1.0 <= d <= 30.0 for d in delays))

    def test_pushback_doubles_up_to_a_cap_and_success_recovers(self):
        pacer = adaptive.MailPacer(10**9)
        pacer.record(latency_seconds=1.0, pushed_back=False)
        previous = pacer.delay(remaining=1, elapsed_seconds=0)
        for _ in range(12):
            pacer.record(latency_seconds=1.0, pushed_back=True)
            current = pacer.delay(remaining=1, elapsed_seconds=0)
            self.assertGreaterEqual(current, previous)
            previous = current
        self.assertLessEqual(previous, 300.0)
        for _ in range(12):
            pacer.record(latency_seconds=1.0, pushed_back=False)
        self.assertLess(pacer.delay(remaining=1, elapsed_seconds=0), previous)

    def test_the_run_never_plans_more_than_its_share_of_the_interval(self):
        pacer = adaptive.MailPacer(3600)
        for _ in range(8):
            pacer.record(latency_seconds=30.0, pushed_back=True)
        remaining = 1000
        total = sum(pacer.delay(remaining=remaining, elapsed_seconds=0) for _ in range(remaining))
        self.assertLessEqual(total, 3600 * 0.5 + 1e-6)
        self.assertEqual(pacer.delay(remaining=5, elapsed_seconds=3600), 0.0)
        self.assertEqual(pacer.delay(remaining=0, elapsed_seconds=0), 0.0)


class ParseEndpointTest(unittest.TestCase):
    KW: ClassVar[dict[str, object]] = {"default_https": False, "http_port": 9000, "https_port": 443}

    def test_url_parts_win_and_gaps_use_scheme_defaults(self):
        cases = {
            "https://h.example:9443/p": ("h.example", 9443, True),
            "http://h.example": ("h.example", 9000, False),
            "https://h.example": ("h.example", 443, True),
            "h.example": ("h.example", 9000, False),
            "h.example:8123": ("h.example", 8123, False),
            "https://[2001:db8::1]:9443": ("[2001:db8::1]", 9443, True),
        }
        for raw, (host, port, https) in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(adaptive.parse_endpoint(raw, **self.KW), adaptive.Endpoint(host, port, https))

    def test_legacy_values_fill_only_what_the_url_leaves_open(self):
        endpoint = adaptive.parse_endpoint("h.example", **self.KW, legacy_port=8086, legacy_https=True)
        self.assertEqual(endpoint, adaptive.Endpoint("h.example", 8086, True))
        endpoint = adaptive.parse_endpoint("http://h.example:1", **self.KW, legacy_port=8086, legacy_https=True)
        self.assertEqual(endpoint, adaptive.Endpoint("h.example", 1, False))

    def test_unusable_urls_are_rejected(self):
        for raw in (
            "",
            "ftp://h.example",
            "https://",
            "h.example:99999",
            "h.example:x",
            "https://user:pw@h.example",
            "h.example?x=1",
            "h.example#frag",
            "http://[nope]:9000",
            "http://[1:2:3:4:5:6:7:8:9]:9000",
            "https://[::1",
            "bad host",
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                adaptive.parse_endpoint(raw, **self.KW)


if __name__ == "__main__":
    unittest.main()
