#!/usr/bin/env python3
#
# crowdsec-abuse-reporter/tests/test_main.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

import ipaddress
import logging
import os
import sys
import types
import unittest
from contextlib import ExitStack, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["SMTP_PASSWORD"] = ""

from app import abuse, autowhitelist
from app import main as crowdsec_main
from app.adaptive import MailPacer

# main() runs these after init_db(), and the tests patch init_db: keep them away from the
# real data/abuse_alerts.db and the network (detect_own_asns asks public-IP services).
_ISOLATED_RUN_STEPS = (
    "set_run_state",
    "detect_own_asns",
    "cleanup_old_records",
    "reap_stale_pending",
    "run_db_maintenance",
)
_run_patches = [patch.object(crowdsec_main, name) for name in _ISOLATED_RUN_STEPS]
_run_patches.append(patch.object(crowdsec_main, "get_alert_stats", return_value={}))


def setUpModule():
    for run_patch in _run_patches:
        run_patch.start()


def tearDownModule():
    for run_patch in _run_patches:
        run_patch.stop()


class DummyInterruptHandler:
    def __init__(self):
        self.interrupted = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        return False


class MainHelpersTest(unittest.TestCase):
    def setUp(self):
        # The print_* helpers honour the root level; capture every level in these tests.
        root = logging.getLogger()
        previous = root.level
        root.setLevel(logging.DEBUG)
        self.addCleanup(root.setLevel, previous)

    def test_nonstandard_email_local_parts_are_no_contact_before_claim(self):
        alert = {"id": 9, "source": {"ip": "203.0.113.5"}, "scenario": "test"}
        for recipient in ("o'hara@example.com", "bang!tag@example.com"):
            with self.subTest(recipient=recipient):
                with (
                    patch.object(crowdsec_main, "WHITELISTED_ASN", frozenset()),
                    patch.object(crowdsec_main, "extract_abuse_contact", return_value=recipient),
                    patch.object(crowdsec_main, "print_processing"),
                    patch.object(crowdsec_main, "print_no_contact_found"),
                    patch.object(crowdsec_main, "claim_alert_for_send") as claim,
                    patch.object(crowdsec_main, "send_abuse_report") as send,
                    patch("app.abuse.print_config_info"),
                ):
                    result = crowdsec_main.process_single_alert(alert, 1, 1, "host")

                self.assertFalse(abuse.validate_email(recipient))
                self.assertEqual(result.error_type, "no_contact")
                claim.assert_not_called()
                send.assert_not_called()

    def test_only_an_uncertain_send_is_finalized_as_unknown_outcome(self):
        alert = {"id": 9, "source": {"ip": "203.0.113.5"}, "scenario": "s"}
        cases = (
            (abuse.UncertainSendError("connection dropped during transfer"), True),
            ("SMTP error: 554 rejected", False),
        )
        for error, expected_unknown in cases:
            with self.subTest(error=type(error).__name__):
                with (
                    patch.object(crowdsec_main, "WHITELISTED_ASN", frozenset()),
                    patch.object(crowdsec_main, "extract_abuse_contact", return_value="abuse@example.com"),
                    patch.object(crowdsec_main, "print_processing"),
                    patch.object(crowdsec_main, "print_mail_error"),
                    patch.object(crowdsec_main, "claim_alert_for_send", return_value=True),
                    patch.object(crowdsec_main, "send_abuse_report", return_value=(False, error)),
                    patch.object(crowdsec_main, "finalize_alert") as finalize,
                ):
                    result = crowdsec_main.process_single_alert(alert, 1, 1, "host")

                self.assertEqual(result.error_type, "send_error")
                self.assertIs(finalize.call_args.kwargs["outcome_unknown"], expected_unknown)

    def test_geoip_asn_whitelist_blocks_send_when_crowdsec_supplies_no_asn(self):
        alert = {"id": 9, "source": {"ip": "203.0.113.5"}, "scenario": "s"}
        with (
            patch.object(crowdsec_main, "WHITELISTED_ASN", frozenset({"8881"})),
            patch.dict(sys.modules, {"app.geoip": MagicMock(lookup=lambda _ip: {"asn": 8881})}),
            patch.object(crowdsec_main, "extract_abuse_contact") as contact,
            patch.object(crowdsec_main, "send_abuse_report") as send,
        ):
            result = crowdsec_main.process_single_alert(alert, 1, 1, "host")
        self.assertEqual(result.error_type, "whitelisted")
        contact.assert_not_called()
        send.assert_not_called()

    def test_whitelisted_network_blocks_send_before_contact_lookup(self):
        alert = {"id": 9, "source": {"ip": "2001:db8:1:2::6"}, "scenario": "s"}
        with (
            patch.object(crowdsec_main, "WHITELISTED_ASN", frozenset()),
            patch.object(crowdsec_main, "WHITELISTED_NETWORKS", (ipaddress.ip_network("2001:db8:1:2::/64"),)),
            patch.object(crowdsec_main, "extract_abuse_contact") as contact,
            patch.object(crowdsec_main, "send_abuse_report") as send,
        ):
            result = crowdsec_main.process_single_alert(alert, 1, 1, "host")
        self.assertEqual(result.error_type, "whitelisted")
        contact.assert_not_called()
        send.assert_not_called()

    @patch.object(crowdsec_main, "print_config_info")
    def test_deduplicate_counts_whitelisted_network_and_keeps_others(self, _print_config_info):
        decisions = [
            {"id": 1, "source": {"ip": "8.8.8.8"}, "scenario": "one"},
            {"id": 2, "source": {"ip": "9.9.9.9"}, "scenario": "two"},
        ]
        with patch.object(crowdsec_main, "WHITELISTED_NETWORKS", (ipaddress.ip_network("8.8.8.0/24"),)):
            alerts, _, _, whitelisted = crowdsec_main.deduplicate_and_filter_alerts(decisions, set())
        self.assertEqual([alert["id"] for alert in alerts], [2])
        self.assertEqual(whitelisted, 1)

    def test_deduplicate_keeps_the_most_confident_alert_per_subnet_and_orders_ipv4_first(self):
        decisions = [
            {"id": 1, "source": {"ip": "2001:4860:4860::8888"}},
            {"id": 2, "source": {"ip": "8.8.8.8"}, "confidence": 2},
            {"id": 3, "source": {"ip": "8.8.8.9"}},
            {"id": 4, "source": {"ip": "2001:4860:4860::8844"}},
        ]
        with patch.object(crowdsec_main, "print_config_info"):
            alerts, *_ = crowdsec_main.deduplicate_and_filter_alerts(decisions, set())
        self.assertEqual([alert["id"] for alert in alerts], [2, 4])

    def test_handled_subnet_covers_every_address_of_it_and_nothing_else(self):
        keys = [
            (1, "203.0.113.5"),
            (2, "203.0.113.250"),
            (3, "203.0.114.5"),
            (4, "2001:db8:1:2::1"),
            (5, "2001:db8:1:ffff::9"),
        ]
        handled = {"203.0.113.77", "2001:db8:1:5::3"}
        result = crowdsec_main.add_handled_subnets(keys, {(3, "203.0.114.5")}, handled)
        self.assertEqual(
            result,
            {
                (1, "203.0.113.5"),
                (2, "203.0.113.250"),
                (3, "203.0.114.5"),
                (4, "2001:db8:1:2::1"),
                (5, "2001:db8:1:ffff::9"),
            },
        )
        self.assertEqual(crowdsec_main.add_handled_subnets(keys, set(), {"203.0.113.77"}), {keys[0], keys[1]})
        with patch.object(crowdsec_main, "IPV4_PREFIX_LENGTH", 0):
            self.assertEqual(crowdsec_main.add_handled_subnets(keys, set(), {"203.0.113.77"}), set())
        self.assertEqual(crowdsec_main.add_handled_subnets(keys, {keys[2]}, set()), {keys[2]})

    def test_get_alert_id_rejects_missing_invalid_and_non_positive_values(self):
        self.assertIsNone(crowdsec_main.get_alert_id({}))
        self.assertIsNone(crowdsec_main.get_alert_id({"id": "nope"}))
        self.assertIsNone(crowdsec_main.get_alert_id({"id": 0}))
        self.assertIsNone(crowdsec_main.get_alert_id({"id": -5}))
        self.assertIsNone(crowdsec_main.get_alert_id({"id": True}))
        self.assertIsNone(crowdsec_main.get_alert_id({"id": 7.5}))
        self.assertIsNone(crowdsec_main.get_alert_id({"id": 9_223_372_036_854_775_808}))
        self.assertIsNone(crowdsec_main.get_alert_id({"id": "9" * 5000}))
        self.assertEqual(crowdsec_main.get_alert_id({"id": "7"}), 7)
        self.assertEqual(crowdsec_main.get_alert_id({"id": " 7 "}), 7)

    def test_get_alert_confidence_handles_integers_outside_float_range(self):
        self.assertEqual(crowdsec_main.get_alert_confidence({"confidence": 10**1000}), 1.0)

    def test_get_alert_ip_falls_back_to_value_context_and_meta(self):
        self.assertEqual(
            crowdsec_main.get_alert_ip({"source": {"scope": "Ip", "value": "202.191.58.34"}}),
            "202.191.58.34",
        )
        self.assertEqual(
            crowdsec_main.get_alert_ip({"context": {"source_ip": "198.51.100.7"}}),
            "198.51.100.7",
        )
        self.assertEqual(
            crowdsec_main.get_alert_ip({"events": [{"meta": [{"key": "source_ip", "value": "203.0.113.9"}]}]}),
            "203.0.113.9",
        )

    @patch.object(crowdsec_main, "print_config_info")
    def test_deduplicate_skips_alerts_with_invalid_ids(self, _print_config_info):
        decisions = [
            {"id": "bad", "source": {"ip": "8.8.8.8"}, "scenario": "one"},
            {"id": 42, "source": {"ip": "9.9.9.9"}, "scenario": "two"},
        ]

        alerts, invalid_ips, invalid_ids, whitelisted = crowdsec_main.deduplicate_and_filter_alerts(decisions, set())

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["id"], 42)
        self.assertEqual(invalid_ips, 0)
        self.assertEqual(invalid_ids, 1)
        self.assertEqual(whitelisted, 0)

    @patch.object(crowdsec_main, "print_internal_ip_skipped")
    def test_is_valid_public_ip_rejects_cgnat_space(self, _print_internal_ip_skipped):
        self.assertFalse(crowdsec_main.is_valid_public_ip("100.64.0.1", 11))
        self.assertTrue(crowdsec_main.is_valid_public_ip("8.8.8.8", 12))

    def test_build_whitelisted_asn_rows_prefers_local_db_names_over_alert_names(self):
        decisions = [
            {"source": {"as_number": "8881", "as_name": "1&1 Versatel"}},
            {"source": {"as_number": "3209", "as_name": "Vodafone"}},
        ]

        with (
            patch.object(crowdsec_main, "WHITELISTED_ASN", frozenset({"8881", "51167", "3209"})),
            patch.dict(
                sys.modules,
                {
                    "app.geoip": types.SimpleNamespace(
                        lookup_asn_providers=lambda _asns: {
                            "8881": "1&1 Versatel GmbH",
                            "3209": "Vodafone GmbH",
                        }
                    )
                },
            ),
        ):
            rows = crowdsec_main.build_whitelisted_asn_rows(decisions)

        self.assertEqual(
            rows,
            [
                ("AS3209", "Vodafone GmbH"),
                ("AS8881", "1&1 Versatel GmbH"),
                ("AS51167", "unknown"),
            ],
        )

    def test_build_whitelisted_asn_rows_uses_local_asn_db_names(self):
        with (
            patch.object(crowdsec_main, "WHITELISTED_ASN", frozenset({"8881", "51167", "3209"})),
            patch.dict(
                sys.modules,
                {
                    "app.geoip": types.SimpleNamespace(
                        lookup_asn_providers=lambda _asns: {
                            "8881": "1&1 Versatel GmbH",
                            "51167": "Contabo GmbH",
                            "3209": "Vodafone GmbH",
                        }
                    )
                },
            ),
        ):
            rows = crowdsec_main.build_whitelisted_asn_rows()

        self.assertEqual(
            rows,
            [
                ("AS3209", "Vodafone GmbH"),
                ("AS8881", "1&1 Versatel GmbH"),
                ("AS51167", "Contabo GmbH"),
            ],
        )

    def test_build_whitelisted_asn_rows_reports_provider_lookup_failure(self):
        def fail_lookup(_asns):
            raise RuntimeError("ASN database unavailable")

        with (
            patch.object(crowdsec_main, "WHITELISTED_ASN", frozenset({"8881"})),
            patch.dict(
                sys.modules,
                {"app.geoip": types.SimpleNamespace(lookup_asn_providers=fail_lookup)},
            ),
            patch.object(crowdsec_main, "print_debug") as debug,
        ):
            rows = crowdsec_main.build_whitelisted_asn_rows()

        self.assertEqual(rows, [("AS8881", "unknown")])
        debug.assert_called_once_with("ASN provider lookup failed: ASN database unavailable")

    def test_build_whitelisted_asn_rows_reports_alert_lookup_failure(self):
        def fail_lookup(_ip):
            raise RuntimeError("GeoIP reader unavailable")

        with (
            patch.object(crowdsec_main, "WHITELISTED_ASN", frozenset({"8881"})),
            patch.dict(
                sys.modules,
                {"app.geoip": types.SimpleNamespace(lookup_asn_providers=lambda _asns: {}, lookup=fail_lookup)},
            ),
            patch.object(crowdsec_main, "print_debug") as debug,
        ):
            rows = crowdsec_main.build_whitelisted_asn_rows([{"source": {"ip": "203.0.113.1", "as_number": "8881"}}])

        self.assertEqual(rows, [("AS8881", "unknown")])
        debug.assert_called_once_with("GeoIP lookup failed for 203.0.113.1: GeoIP reader unavailable")

    def test_build_whitelisted_asn_rows_falls_back_to_alert_as_name(self):
        decisions = [{"source": {"as_number": "8881", "as_name": "1&1 Versatel"}}]

        with (
            patch.object(crowdsec_main, "WHITELISTED_ASN", frozenset({"8881", "51167"})),
            patch.dict(sys.modules, {"app.geoip": types.SimpleNamespace(lookup_asn_providers=lambda _asns: {})}),
        ):
            rows = crowdsec_main.build_whitelisted_asn_rows(decisions)

        self.assertEqual(rows, [("AS8881", "1&1 Versatel"), ("AS51167", "unknown")])

    def test_build_whitelisted_asn_rows_falls_back_to_geoip_provider(self):
        decisions = [{"source": {"ip": "203.0.113.1", "as_number": "8881"}}]
        geoip = types.SimpleNamespace(
            lookup_asn_providers=lambda _asns: {},
            lookup=lambda _ip: {"provider": "Versatel via GeoIP"},
        )

        with (
            patch.object(crowdsec_main, "WHITELISTED_ASN", frozenset({"8881"})),
            patch.dict(sys.modules, {"app.geoip": geoip}),
        ):
            rows = crowdsec_main.build_whitelisted_asn_rows(decisions)

        self.assertEqual(rows, [("AS8881", "Versatel via GeoIP")])

    def test_whitelist_check_ignores_other_asns_and_fails_open_without_geoip(self):
        alert = {"source": {"ip": "203.0.113.5"}}
        with patch.object(crowdsec_main, "WHITELISTED_ASN", frozenset({"8881"})):
            with patch.dict(sys.modules, {"app.geoip": MagicMock(lookup=lambda _ip: {"asn": 64500})}):
                self.assertEqual(crowdsec_main._whitelisted_asn_for_alert(alert, "203.0.113.5"), "")
            with (
                patch.dict(sys.modules, {"app.geoip": MagicMock(lookup=MagicMock(side_effect=RuntimeError("no db")))}),
                patch.object(crowdsec_main, "print_debug"),
            ):
                self.assertEqual(crowdsec_main._whitelisted_asn_for_alert(alert, "203.0.113.5"), "")
                matching = {"source": {"ip": "203.0.113.5", "as_number": "8881"}}
                self.assertEqual(crowdsec_main._whitelisted_asn_for_alert(matching, "203.0.113.5"), "8881")

    def test_build_alert_overview_rows_ranks_countries_and_patterns(self):
        decisions = [
            {"scenario": "ssh-bf", "source": {"cn": "DE"}},
            {"scenario": "ssh-bf", "source": {"cn": "DE"}},
            {"scenario": "http-scan", "source": {"cn": "US"}},
            {"scenario": "redis-bf", "source": {"country": "FR"}},
            {"scenario": "", "source": {}},
        ]

        rows = crowdsec_main.build_alert_overview_rows(decisions, limit=3)

        self.assertEqual(
            rows,
            [
                (1, "DE", 2, "ssh-bf", 2),
                (2, "US", 1, "http-scan", 1),
                (3, "FR", 1, "redis-bf", 1),
            ],
        )

    @patch.object(crowdsec_main, "print_summary_header")
    @patch.object(crowdsec_main, "print_config_info")
    def test_print_alert_overview_table_formats_compact_ranking(
        self,
        mock_print_config_info,
        mock_print_summary_header,
    ):
        crowdsec_main.print_alert_overview_table(
            [
                {"scenario": "very-long-attack-pattern-name-that-needs-truncation", "source": {"cn": "Germany"}},
                {"scenario": "ssh-bf", "source": {"cn": "Germany"}},
                {"scenario": "ssh-bf", "source": {"cn": "US"}},
            ],
            limit=2,
        )

        mock_print_summary_header.assert_called_once_with("CURRENT ACTIVE REPORTABLE SIGNALS")
        printed = [call.args[0] for call in mock_print_config_info.call_args_list]
        self.assertIn("Country", printed[0])
        self.assertIn("Attack pattern", printed[0])
        self.assertIn("Germany", printed[2])
        self.assertIn("ssh-bf", printed[2])
        self.assertIn("very-long-attack-pattern-name-tha...", printed[3])

    def test_print_whitelisted_asn_table_prints_local_provider_names(self):
        with (
            patch.object(crowdsec_main, "WHITELISTED_ASN", frozenset({"8881", "51167", "3209"})),
            patch.object(
                crowdsec_main,
                "build_whitelisted_asn_rows",
                return_value=[
                    ("AS3209", "Vodafone GmbH"),
                    ("AS8881", "1&1 Versatel GmbH"),
                    ("AS51167", "Contabo GmbH"),
                ],
            ),
            patch.object(crowdsec_main, "print_debug") as mock_print,
        ):
            crowdsec_main.print_whitelisted_asn_table()

        printed = [call.args[0] for call in mock_print.call_args_list]
        self.assertIn("Configured whitelisted ASNs:", printed)
        self.assertIn("  AS8881   1&1 Versatel GmbH", printed)
        self.assertIn("  AS51167  Contabo GmbH", printed)
        self.assertIn("  AS3209   Vodafone GmbH", printed)
        self.assertLess(
            printed.index("  AS8881   1&1 Versatel GmbH"),
            printed.index("  AS51167  Contabo GmbH"),
        )
        self.assertLess(
            printed.index("  AS51167  Contabo GmbH"),
            printed.index("  AS3209   Vodafone GmbH"),
        )

    @patch.object(crowdsec_main, "send_abuse_mail", return_value=(True, None))
    @patch.object(crowdsec_main, "build_xarf_report", return_value='{"type": "login_attack\\r\\nX-Evil: 1"}')
    @patch.object(crowdsec_main, "build_mail_body", return_value="body")
    def test_send_abuse_report_sanitizes_subject_headers(
        self,
        _build_mail_body,
        _build_xarf_report,
        mock_send_abuse_mail,
    ):
        alert = {
            "id": 99,
            "source": {"ip": "1.2.3.4\r\nBcc: hidden@example.com"},
            "scenario": "ssh\r\nX-Injected: header",
        }

        crowdsec_main.send_abuse_report(
            alert,
            recipient="abuse@example.com",
            hostname="sensor.example.net",
        )

        subject = mock_send_abuse_mail.call_args.kwargs["subject"]
        # Assert only the invariant (single line, no CR/LF), not the exact string,
        # so the sanitization strategy can change.
        self.assertNotIn("\n", subject)
        self.assertNotIn("\r", subject)
        self.assertEqual(subject.splitlines(), [subject])
        self.assertTrue(subject.startswith("XARF Abuse Report - "))

    def test_error_escaping_the_send_is_an_unknown_outcome_but_a_build_error_stays_retryable(self):
        alert = {"id": 9, "source": {"ip": "203.0.113.5"}, "scenario": "s"}
        with (
            patch.object(crowdsec_main, "build_mail_body", return_value="body"),
            patch.object(crowdsec_main, "build_xarf_report", return_value='{"type": "t"}'),
            patch.object(crowdsec_main, "send_abuse_mail", side_effect=OSError("close failed")),
        ):
            ok, error = crowdsec_main.send_abuse_report(alert, "abuse@example.com", "host")
        self.assertFalse(ok)
        self.assertIsInstance(error, abuse.UncertainSendError)
        with (
            patch.object(crowdsec_main, "build_mail_body", side_effect=KeyError("source")),
            patch.object(crowdsec_main, "send_abuse_mail") as send,
        ):
            ok, error = crowdsec_main.send_abuse_report(alert, "abuse@example.com", "host")
        self.assertFalse(ok)
        self.assertNotIsInstance(error, abuse.UncertainSendError)
        send.assert_not_called()

    def _pace(self, pacer, result, handler=None, remaining=5):
        handler = handler or DummyInterruptHandler()
        with patch.object(crowdsec_main, "interruptible_sleep") as mock_sleep:
            crowdsec_main.pace_after_send(
                pacer, result, remaining=remaining, elapsed_seconds=0.0, interrupt_handler=handler
            )
        return mock_sleep, handler

    def test_pacing_waits_only_after_an_smtp_exchange_via_the_interruptible_sleep(self):
        pacer = MailPacer(21600)
        sent = crowdsec_main.ProcessResult(success=True, send_seconds=2.0)
        mock_sleep, handler = self._pace(pacer, sent)
        mock_sleep.assert_called_once_with(6, handler)

        skipped = crowdsec_main.ProcessResult(success=False, error_type="no_contact")
        mock_sleep, _ = self._pace(pacer, skipped)
        mock_sleep.assert_not_called()

    def test_a_failed_send_lengthens_the_next_wait_and_successes_relax_it(self):
        pacer = MailPacer(21600)
        failed = crowdsec_main.ProcessResult(success=False, error_type="send_error", send_seconds=1.0)
        sent = crowdsec_main.ProcessResult(success=True, send_seconds=1.0)
        waits = []
        for result in (sent, failed, failed, sent, sent, sent):
            mock_sleep, _ = self._pace(pacer, result)
            waits.append(mock_sleep.call_args.args[0])
        self.assertLess(waits[0], waits[1])
        self.assertLess(waits[1], waits[2])
        self.assertLess(waits[5], waits[2])

    def test_a_report_that_could_not_be_built_does_not_affect_pacing(self):
        alert = {"id": 9, "source": {"ip": "8.8.8.8"}, "scenario": "s"}
        with (
            patch.object(crowdsec_main, "extract_abuse_contact", return_value="abuse@example.com"),
            patch.object(crowdsec_main, "claim_alert_for_send", return_value=True),
            patch.object(crowdsec_main, "finalize_alert"),
            patch.object(crowdsec_main, "build_mail_body", side_effect=ValueError("bad")),
            patch.object(crowdsec_main, "print_processing"),
            patch.object(crowdsec_main, "print_mail_error"),
        ):
            result = crowdsec_main.process_single_alert(alert, 1, 2, "host")
        pacer = MagicMock()
        mock_sleep, _ = self._pace(pacer, result)
        self.assertEqual(result.error_type, "send_error")
        pacer.record.assert_not_called()
        mock_sleep.assert_not_called()

    def test_the_metrics_snapshot_process_prints_no_banner(self):
        with (
            patch.object(crowdsec_main, "METRICS_ONLY", True),
            patch.object(crowdsec_main, "METRICS_BACKEND", "influxdb2"),
            patch.object(crowdsec_main, "setup_logging"),
            patch.object(crowdsec_main, "get_node_ip", return_value="203.0.113.1"),
            patch.object(crowdsec_main, "_run_metrics_snapshot", return_value=0),
            patch.object(crowdsec_main, "print_banner") as banner,
        ):
            self.assertEqual(crowdsec_main._run("2026-01-01T00:00:00Z"), 0)
        banner.assert_not_called()

    def test_no_wait_after_the_last_mail(self):
        mock_sleep, _ = self._pace(
            MailPacer(21600), crowdsec_main.ProcessResult(success=True, send_seconds=1.0), remaining=0
        )
        mock_sleep.assert_not_called()

    def test_handled_alerts_excludes_database_errors(self):
        stats = crowdsec_main.ProcessingStats(
            mails_sent=1,
            no_contact=2,
            dns_errors=3,
            send_errors=4,
            database_errors=5,
        )

        self.assertEqual(stats.handled_alerts(), 10)

    def test_print_detailed_summary_uses_compact_sectioned_layout(self):
        stats = crowdsec_main.ProcessingStats(
            mails_sent=1,
            no_contact=0,
            whitelisted_asns=1,
            total_processing_time=0.86,
            start_time=0.0,
        )

        with patch.object(crowdsec_main.time, "monotonic", return_value=32.04):
            buffer = StringIO()
            with redirect_stdout(buffer):
                crowdsec_main.print_detailed_summary(
                    stats,
                    total_alerts=3,
                    unique_alerts=1,
                    mails_sent_details=[
                        (
                            61,
                            "45.79.207.252",
                            "local/uiw-scan-one_port",
                            "abuse@akamai.com, abuse@linode.com",
                        )
                    ],
                )

        output = buffer.getvalue()
        self.assertIn("Run summary", output)
        self.assertIn("Overview", output)
        self.assertIn("Eligible after filtering   : 1", output)
        self.assertIn("Results", output)
        self.assertIn("Performance", output)
        self.assertIn("Total processing time  : 32.04s", output)
        self.assertIn("Sent emails (1)", output)
        self.assertIn("1. Alert #61 | 45.79.207.252 | local/uiw-scan-one_port", output)
        self.assertIn("Recipients: abuse@akamai.com, abuse@linode.com", output)

    def test_print_detailed_summary_truncates_sent_email_list(self):
        stats = crowdsec_main.ProcessingStats(
            mails_sent=6,
            total_processing_time=6.0,
            start_time=0.0,
        )
        mails = [(index, f"198.51.100.{index}", f"scenario-{index}", "abuse@example.com") for index in range(1, 7)]

        with patch.object(crowdsec_main.time, "monotonic", return_value=12.0):
            buffer = StringIO()
            with redirect_stdout(buffer):
                crowdsec_main.print_detailed_summary(
                    stats,
                    total_alerts=6,
                    unique_alerts=6,
                    mails_sent_details=mails,
                )

        output = buffer.getvalue()
        self.assertIn("Sent emails (6)", output)
        self.assertIn("5. Alert #5 | 198.51.100.5 | scenario-5", output)
        self.assertNotIn("6. Alert #6 | 198.51.100.6 | scenario-6", output)
        self.assertIn("... 1 more entry not shown", output)

    def test_main_counts_database_persistence_failures(self):
        alerts = [
            {"id": 1, "source": {"ip": "8.8.8.8"}, "scenario": "one"},
            {"id": 2, "source": {"ip": "9.9.9.9"}, "scenario": "two"},
        ]
        result = crowdsec_main.ProcessResult(
            success=True,
            alert_id=1,
            ip="8.8.8.8",
            scenario="one",
            recipient="abuse@example.com",
            processing_time=0.1,
            db_error=True,
        )

        fake_geoip = types.SimpleNamespace(ensure_geoip_databases=lambda: {"city": True, "asn": True})

        with (
            patch.dict(sys.modules, {"app.geoip": fake_geoip}),
            patch.object(crowdsec_main, "GracefulInterruptHandler", DummyInterruptHandler),
            patch.object(crowdsec_main, "print_banner"),
            patch.object(crowdsec_main, "print_summary_header"),
            patch.object(crowdsec_main, "print_stat_item"),
            patch.object(crowdsec_main, "print_detailed_summary") as mock_summary,
            patch.object(crowdsec_main, "print_config_info"),
            patch.object(crowdsec_main, "init_db"),
            patch.object(crowdsec_main, "get_node_ip", return_value="127.0.0.1"),
            patch.object(crowdsec_main, "get_crowdsec_decisions", return_value=alerts),
            patch.object(crowdsec_main, "batch_check_processed_alerts", return_value=set()),
            patch.object(crowdsec_main, "handled_ips", return_value=set()),
            patch.object(
                crowdsec_main,
                "deduplicate_and_filter_alerts",
                return_value=([alerts[0]], 0, 0, 0),
            ),
            patch.object(crowdsec_main, "process_single_alert", return_value=result) as mock_process_single_alert,
        ):
            crowdsec_main.main()

        self.assertEqual(mock_process_single_alert.call_count, 1)
        stats = mock_summary.call_args.args[0]
        self.assertEqual(stats.database_errors, 1)

    def test_main_exits_cleanly_with_hint_on_lapi_credentials_error(self):
        fake_geoip = types.SimpleNamespace(ensure_geoip_databases=lambda: {"city": True, "asn": True})
        fetch_error = crowdsec_main.CrowdSecFetchError(
            "LAPI authentication failed with HTTP 403 (Forbidden).",
            hint=(
                "Use `docker exec -it <your crowdsec container name> "
                "cat /etc/crowdsec/local_api_credentials.yaml` to inspect the "
                "generated credentials."
            ),
        )

        with (
            patch.dict(sys.modules, {"app.geoip": fake_geoip}),
            patch.object(crowdsec_main, "print_banner"),
            patch.object(crowdsec_main, "print_summary_header"),
            patch.object(crowdsec_main, "print_config_info") as mock_print_config_info,
            patch.object(crowdsec_main, "print_debug", mock_print_config_info),
            patch.object(crowdsec_main, "print_error", mock_print_config_info),
            patch.object(crowdsec_main, "GracefulInterruptHandler", DummyInterruptHandler),
            patch.object(crowdsec_main, "init_db"),
            patch.object(crowdsec_main, "get_node_ip", return_value="127.0.0.1"),
            patch.object(
                crowdsec_main,
                "get_active_nameservers",
                return_value=["1.1.1.1", "9.9.9.9"],
            ),
            patch.object(
                crowdsec_main,
                "get_crowdsec_decisions",
                side_effect=fetch_error,
            ),
        ):
            exit_code = crowdsec_main.main()

        self.assertEqual(exit_code, 1)
        printed_messages = [call.args[0] for call in mock_print_config_info.call_args_list]
        self.assertIn(
            "Could not fetch CrowdSec decisions: LAPI authentication failed with HTTP 403 (Forbidden).",
            printed_messages,
        )
        self.assertIn(
            "Hint: Use `docker exec -it <your crowdsec container name> "
            "cat /etc/crowdsec/local_api_credentials.yaml` to inspect the "
            "generated credentials.",
            printed_messages,
        )

    def test_main_prints_whitelisted_asn_table_before_fetch(self):
        fake_geoip = types.SimpleNamespace(ensure_geoip_databases=lambda: {"city": True, "asn": True})

        with (
            patch.dict(sys.modules, {"app.geoip": fake_geoip}),
            patch.object(crowdsec_main, "print_banner"),
            patch.object(crowdsec_main, "print_summary_header"),
            patch.object(crowdsec_main, "print_stat_item"),
            patch.object(crowdsec_main, "print_detailed_summary"),
            patch.object(crowdsec_main, "print_config_info") as mock_print_config_info,
            patch.object(crowdsec_main, "print_debug", mock_print_config_info),
            patch.object(crowdsec_main, "print_error", mock_print_config_info),
            patch.object(crowdsec_main, "GracefulInterruptHandler", DummyInterruptHandler),
            patch.object(crowdsec_main, "init_db"),
            patch.object(crowdsec_main, "get_node_ip", return_value="127.0.0.1"),
            patch.object(
                crowdsec_main,
                "get_active_nameservers",
                return_value=["127.0.0.11"],
            ),
            patch.object(
                crowdsec_main,
                "get_crowdsec_decisions",
                side_effect=crowdsec_main.CrowdSecFetchError("boom"),
            ),
            patch.object(crowdsec_main, "batch_check_processed_alerts", return_value=set()),
            patch.object(crowdsec_main, "handled_ips", return_value=set()),
            patch.object(crowdsec_main, "WHITELISTED_ASN", frozenset({"8881", "51167"})),
            patch.object(
                crowdsec_main,
                "build_whitelisted_asn_rows",
                return_value=[
                    ("AS8881", "1&1 Versatel GmbH"),
                    ("AS51167", "Contabo GmbH"),
                ],
            ),
        ):
            exit_code = crowdsec_main.main()

        self.assertEqual(exit_code, 1)
        printed_messages = [call.args[0] for call in mock_print_config_info.call_args_list]
        self.assertIn("Configured whitelisted ASNs:", printed_messages)
        self.assertTrue(any(msg.strip().startswith("ASN") and "Provider" in msg for msg in printed_messages))
        self.assertIn("  AS8881   1&1 Versatel GmbH", printed_messages)
        self.assertIn("  AS51167  Contabo GmbH", printed_messages)


class WhitelistAsnTableOrderTest(unittest.TestCase):
    """The whitelist table must be printed after the GeoIP databases are ready.

    Provider names are resolved from the local ASN MMDB. Printed earlier, every
    entry shows as "unknown" while that database is not on disk yet (cold start
    without an image baseline, or a first run that downloads it).
    """

    def test_table_is_printed_after_geoip_is_ensured(self):
        calls: list[str] = []
        fake_geoip = types.SimpleNamespace(
            ensure_geoip_databases=lambda: (
                calls.append("geoip"),
                {"city": True, "asn": True},
            )[1],
            GeoIPUnavailableError=crowdsec_main.GeoIPUnavailableError,
        )

        quiet = [
            "print_banner",
            "print_summary_header",
            "print_config_info",
            "print_database_error",
            "get_alert_stats",
            "detect_own_asns",
        ]
        with ExitStack() as stack:
            stack.enter_context(patch.dict(sys.modules, {"app.geoip": fake_geoip}))
            for name in quiet:
                stack.enter_context(patch.object(crowdsec_main, name))
            stack.enter_context(
                patch.object(
                    crowdsec_main,
                    "print_whitelisted_asn_table",
                    side_effect=lambda *_a, **_k: calls.append("table"),
                )
            )
            stack.enter_context(patch.object(crowdsec_main, "get_node_ip", return_value="203.0.113.1"))
            # Stops the run right after the two calls under test, so the rest of
            # the pipeline needs no mocking.
            stack.enter_context(patch.object(crowdsec_main, "init_db", side_effect=RuntimeError("stop here")))
            stack.enter_context(patch.object(crowdsec_main, "GracefulInterruptHandler", DummyInterruptHandler))
            stack.enter_context(redirect_stdout(StringIO()))
            code = crowdsec_main.main()

        self.assertEqual(code, 1)
        self.assertEqual(calls, ["geoip", "table"])


class AutoWhitelistTest(unittest.TestCase):
    """AUTOWHITELIST adds the ASN of the host's own public IP to the effective whitelist."""

    def setUp(self):
        root = logging.getLogger()
        previous = root.level
        root.setLevel(logging.DEBUG)
        self.addCleanup(root.setLevel, previous)
        self.clock = [1000.0]
        for target, value in (
            ("_entries", {}),
            ("_checked_at", None),
            ("AUTOWHITELIST", True),
            ("AUTOWHITELIST_INTERVAL", 3600),
            ("_now", lambda: self.clock[0]),
        ):
            patcher = patch.object(autowhitelist, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.detector = MagicMock()
        self.lookups: list[str] = []
        self.asn_by_ip: dict[str, object] = {}
        for target, kwargs in (
            ("PublicIPDetector", {"return_value": self.detector}),
            ("lookup", {"side_effect": self._lookup}),
            ("print_config_info", {}),
            ("print_warning", {}),
        ):
            patcher = patch.object(autowhitelist, target, **kwargs)
            setattr(self, target, patcher.start())
            self.addCleanup(patcher.stop)

    def _lookup(self, ip):
        self.lookups.append(ip)
        value = self.asn_by_ip[ip]
        if isinstance(value, Exception):
            raise value
        return {"asn": value, "provider": "Own ISP"}

    def _detects(self, ipv4="198.51.100.9", ipv6=None, error=None):
        def family(address):
            return types.SimpleNamespace(address=address, error=None if address else "timeout")

        self.detector.detect_all.side_effect = error
        self.detector.detect_all.return_value = types.SimpleNamespace(ipv4=family(ipv4), ipv6=family(ipv6))

    def _elapse(self, seconds):
        self.clock[0] += seconds

    def test_detected_asn_is_added_and_logged(self):
        self._detects()
        self.asn_by_ip = {"198.51.100.9": 64500}
        self.assertEqual(autowhitelist.detect_own_asns(), frozenset({"64500"}))
        self.assertEqual(autowhitelist.auto_whitelisted_asns(), frozenset({"64500"}))
        self.assertIn("AS64500", self.print_config_info.call_args.args[0])
        self.print_warning.assert_not_called()

    def test_both_families_are_resolved(self):
        self._detects(ipv6="2001:db8::9")
        self.asn_by_ip = {"198.51.100.9": 64500, "2001:db8::9": 64501}
        self.assertEqual(autowhitelist.detect_own_asns(), frozenset({"64500", "64501"}))

    def test_switch_off_makes_no_network_call(self):
        with patch.object(autowhitelist, "AUTOWHITELIST", False):
            self.assertEqual(autowhitelist.detect_own_asns(), frozenset())
            self._elapse(10_000)
            self.assertEqual(autowhitelist.auto_whitelisted_asns(), frozenset())
        self.detector.detect_all.assert_not_called()

    def test_nothing_is_detected_before_the_first_explicit_detection(self):
        self._elapse(10_000)
        self.assertEqual(autowhitelist.auto_whitelisted_asns(), frozenset())
        self.detector.detect_all.assert_not_called()

    def test_no_recheck_before_the_interval_elapsed(self):
        self._detects()
        self.asn_by_ip = {"198.51.100.9": 64500}
        autowhitelist.detect_own_asns()
        self._elapse(3599)
        autowhitelist.auto_whitelisted_asns()
        self.detector.detect_all.assert_called_once()

    def test_unchanged_ip_and_asn_are_rechecked_without_a_new_log_line(self):
        self._detects()
        self.asn_by_ip = {"198.51.100.9": 64500}
        autowhitelist.detect_own_asns()
        self._elapse(3600)
        self.assertEqual(autowhitelist.auto_whitelisted_asns(), frozenset({"64500"}))
        self.assertEqual(self.detector.detect_all.call_count, 2)
        self.assertEqual(self.lookups, ["198.51.100.9", "198.51.100.9"])
        self.print_config_info.assert_called_once()

    def test_asn_change_for_an_unchanged_ip_replaces_the_entry(self):
        self._detects()
        self.asn_by_ip = {"198.51.100.9": 64500}
        autowhitelist.detect_own_asns()
        self.asn_by_ip = {"198.51.100.9": 64600}
        self._elapse(3600)
        self.assertEqual(autowhitelist.auto_whitelisted_asns(), frozenset({"64600"}))
        self.assertIn("AS64500 -> AS64600", self.print_config_info.call_args.args[0])

    def test_ip_change_without_a_known_asn_drops_the_stale_entry(self):
        self._detects()
        self.asn_by_ip = {"198.51.100.9": 64500, "203.0.113.50": None}
        autowhitelist.detect_own_asns()
        self._detects(ipv4="203.0.113.50")
        self._elapse(3600)
        self.assertEqual(autowhitelist.auto_whitelisted_asns(), frozenset())
        self.assertIn("AS64500 no longer whitelisted", self.print_warning.call_args.args[0])

    def test_slow_detection_does_not_shorten_the_pause_to_the_next_check(self):
        self._detects()
        self.asn_by_ip = {"198.51.100.9": 64500}
        autowhitelist.detect_own_asns()
        self._elapse(3600)
        result = self.detector.detect_all.return_value

        def slow():
            self._elapse(4000)
            return result

        self.detector.detect_all.side_effect = slow
        autowhitelist.auto_whitelisted_asns()
        autowhitelist.auto_whitelisted_asns()
        self.assertEqual(self.detector.detect_all.call_count, 2)

    def test_unexpected_result_shape_is_contained_per_family(self):
        self.asn_by_ip = {"198.51.100.9": 64500}
        family = types.SimpleNamespace(address="198.51.100.9", error=None)
        self.detector.detect_all.return_value = types.SimpleNamespace(ipv4=family)
        self.assertEqual(autowhitelist.detect_own_asns(), frozenset({"64500"}))
        self.print_warning.assert_called_once()

    def test_changed_ip_replaces_the_entry_and_logs_the_change(self):
        self._detects()
        self.asn_by_ip = {"198.51.100.9": 64500, "203.0.113.50": 64600}
        autowhitelist.detect_own_asns()
        self._detects(ipv4="203.0.113.50")
        self._elapse(3600)
        self.assertEqual(autowhitelist.auto_whitelisted_asns(), frozenset({"64600"}))
        message = self.print_config_info.call_args.args[0]
        self.assertIn("AS64500", message)
        self.assertIn("AS64600", message)

    def test_failed_recheck_keeps_the_last_asn_and_warns(self):
        self._detects()
        self.asn_by_ip = {"198.51.100.9": 64500}
        autowhitelist.detect_own_asns()
        self._elapse(3600)
        self._detects(ipv4=None)
        self.assertEqual(autowhitelist.auto_whitelisted_asns(), frozenset({"64500"}))
        self.print_warning.assert_called_once()
        self._elapse(3600)
        self._detects(error=RuntimeError("boom"))
        self.assertEqual(autowhitelist.auto_whitelisted_asns(), frozenset({"64500"}))
        self.assertEqual(self.print_warning.call_count, 2)

    def test_failed_asn_lookup_after_ip_change_keeps_the_last_asn(self):
        self._detects()
        self.asn_by_ip = {"198.51.100.9": 64500, "203.0.113.50": OSError("no db")}
        autowhitelist.detect_own_asns()
        self._detects(ipv4="203.0.113.50")
        self._elapse(3600)
        self.assertEqual(autowhitelist.auto_whitelisted_asns(), frozenset({"64500"}))
        self.print_warning.assert_called_once()

    def test_first_detection_failure_warns_and_does_not_raise(self):
        self._detects(error=RuntimeError("boom"))
        self.assertEqual(autowhitelist.detect_own_asns(), frozenset())
        self.assertEqual(self.print_warning.call_count, 2)

    def test_one_shot_run_resolves_once(self):
        # A RUN_ONCE run is short: only the explicit startup detection reaches the network.
        self._detects()
        self.asn_by_ip = {"198.51.100.9": 64500}
        autowhitelist.detect_own_asns()
        for _ in range(5):
            self._elapse(60)
            autowhitelist.auto_whitelisted_asns()
        self.detector.detect_all.assert_called_once()

    def test_alert_from_own_asn_is_not_reported_but_other_asn_is(self):
        own = {"id": 1, "source": {"ip": "1.1.1.1", "as_number": "64500"}, "scenario": "s"}
        other = {"id": 2, "source": {"ip": "8.8.8.8", "as_number": "64999"}, "scenario": "s"}
        with (
            patch.object(crowdsec_main, "WHITELISTED_ASN", frozenset()),
            patch.object(crowdsec_main, "WHITELISTED_NETWORKS", ()),
            patch.object(crowdsec_main, "auto_whitelisted_asns", return_value=frozenset({"64500"})),
            patch.object(crowdsec_main, "print_config_info"),
        ):
            kept, _invalid, _bad_id, whitelisted = crowdsec_main.deduplicate_and_filter_alerts([own, other], set())
        self.assertEqual([alert["id"] for alert in kept], [2])
        self.assertEqual(whitelisted, 1)

    def test_send_is_blocked_for_own_asn_only(self):
        alert = {"id": 9, "source": {"ip": "198.51.100.77", "as_number": "64500"}, "scenario": "s"}
        with (
            patch.object(crowdsec_main, "WHITELISTED_ASN", frozenset()),
            patch.object(crowdsec_main, "auto_whitelisted_asns", return_value=frozenset({"64500"})),
            patch.object(crowdsec_main, "extract_abuse_contact") as contact,
            patch.object(crowdsec_main, "send_abuse_report") as send,
        ):
            result = crowdsec_main.process_single_alert(alert, 1, 1, "host")
        self.assertEqual(result.error_type, "whitelisted")
        contact.assert_not_called()
        send.assert_not_called()

    def test_manual_whitelist_still_works_without_auto_entry(self):
        alert = {"id": 3, "source": {"ip": "203.0.113.5", "as_number": "8881"}, "scenario": "s"}
        with (
            patch.object(crowdsec_main, "WHITELISTED_ASN", frozenset({"8881"})),
            patch.object(crowdsec_main, "auto_whitelisted_asns", return_value=frozenset()),
        ):
            self.assertEqual(crowdsec_main._whitelisted_asn_for_alert(alert, "203.0.113.5"), "8881")
            self.assertEqual(
                crowdsec_main._effective_whitelisted_asn(),
                frozenset({"8881"}),
            )

    def test_manual_and_auto_entries_are_combined(self):
        with (
            patch.object(crowdsec_main, "WHITELISTED_ASN", frozenset({"8881"})),
            patch.object(crowdsec_main, "auto_whitelisted_asns", return_value=frozenset({"64500"})),
        ):
            self.assertEqual(crowdsec_main._effective_whitelisted_asn(), frozenset({"8881", "64500"}))


if __name__ == "__main__":
    unittest.main()
