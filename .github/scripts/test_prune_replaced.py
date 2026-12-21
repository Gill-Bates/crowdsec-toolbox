#!/usr/bin/env python3
#
# .github/scripts/test_prune_replaced.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

import contextlib
import http.client
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import prune_replaced


def _digest(char: str) -> str:
    return "sha256:" + char * 64


class _FakeRegistry:
    def __init__(self, tags, delete_status=202):
        self.tags = tags
        self.delete_status = delete_status
        self.deleted = []

    def list_tags(self):
        return list(self.tags)

    def manifest(self, reference):
        digest, children = self.tags[reference]
        return 200, digest, {"manifests": [{"digest": child} for child in children]}

    def delete(self, digest):
        self.deleted.append(digest)
        return self.delete_status


class PruneReplacedTest(unittest.TestCase):
    """A rebuild must free the replaced objects, and never one a tag still reaches."""

    def test_replaced_index_and_children_are_deleted_current_ones_kept(self):
        old_index, old_child, new_index, new_child, shared = (_digest(c) for c in "abcde")
        registry = _FakeRegistry({"abuse-reporter-1.0.0": (new_index, [new_child, shared])})
        with contextlib.redirect_stderr(io.StringIO()):
            deleted, kept = prune_replaced.prune(registry, [old_index, old_child, shared, new_index])
        self.assertEqual(deleted, [old_index, old_child])
        self.assertEqual(kept, [shared, new_index])
        self.assertEqual(registry.deleted, [old_index, old_child])

    def test_already_gone_counts_as_deleted_other_errors_fail(self):
        gone = _digest("a")
        tags = {"metrics-exporter-latest": (_digest("b"), [])}
        with contextlib.redirect_stderr(io.StringIO()):
            deleted, _ = prune_replaced.prune(_FakeRegistry(tags, delete_status=404), [gone])
        self.assertEqual(deleted, [gone])
        with self.assertRaises(prune_replaced.PruneError):
            prune_replaced.prune(_FakeRegistry(tags, delete_status=403), [gone])

    def test_invalid_snapshot_deletes_nothing(self):
        for before in ([_digest("a"), "abuse-reporter-latest"], [None], {"digest": _digest("a")}):
            registry = _FakeRegistry({})
            with self.subTest(before=before), self.assertRaises(prune_replaced.PruneError):
                prune_replaced.prune(registry, before)
            self.assertEqual(registry.deleted, [])

    def test_empty_current_tags_with_a_snapshot_delete_nothing(self):
        registry = _FakeRegistry({})
        with self.assertRaises(prune_replaced.PruneError):
            prune_replaced.prune(registry, [_digest("a")])
        self.assertEqual(registry.deleted, [])
        self.assertEqual(prune_replaced.prune(registry, []), ([], []))

    def test_transport_failures_become_prune_errors_and_close_the_connection(self):
        broken = mock.Mock()
        broken.request.side_effect = http.client.IncompleteRead(b"")
        with mock.patch.object(prune_replaced.http.client, "HTTPSConnection", return_value=broken):
            with self.assertRaises(prune_replaced.PruneError):
                prune_replaced.Registry("owner/crowdsec-toolbox", "t").list_tags()
            with (
                mock.patch.dict("os.environ", {"DOCKERHUB_USERNAME": "u", "DOCKERHUB_TOKEN": "p"}),
                self.assertRaises(prune_replaced.PruneError),
            ):
                prune_replaced.login("owner/crowdsec-toolbox")
        self.assertEqual(broken.close.call_count, 2)

    def test_login_without_a_token_is_an_error(self):
        answer = mock.Mock()
        answer.getresponse.return_value.status = 200
        answer.getresponse.return_value.read.return_value = b"{}"
        with (
            mock.patch.object(prune_replaced.http.client, "HTTPSConnection", return_value=answer),
            mock.patch.dict("os.environ", {"DOCKERHUB_USERNAME": "u", "DOCKERHUB_TOKEN": "p"}),
            self.assertRaises(prune_replaced.PruneError),
        ):
            prune_replaced.login("owner/crowdsec-toolbox")
        answer.close.assert_called_once()

    def test_snapshot_token_cannot_delete(self):
        answer = mock.Mock()
        answer.getresponse.return_value.status = 200
        answer.getresponse.return_value.read.return_value = b'{"token": "t"}'
        scopes = {}
        for delete in (False, True):
            with (
                mock.patch.object(prune_replaced.http.client, "HTTPSConnection", return_value=answer),
                mock.patch.dict("os.environ", {"DOCKERHUB_USERNAME": "u", "DOCKERHUB_TOKEN": "p"}),
            ):
                prune_replaced.login("owner/crowdsec-toolbox", delete=delete)
            scopes[delete] = answer.request.call_args.args[1]
        self.assertNotIn("delete", scopes[False])
        self.assertIn("delete", scopes[True])

    def test_missing_environment_is_reported_not_raised(self):
        errors = io.StringIO()
        with mock.patch.dict("os.environ", {}, clear=True), contextlib.redirect_stderr(errors):
            self.assertEqual(prune_replaced.main(["prune", "f.json"]), 1)
        self.assertIn("DOCKERHUB_TOKEN", errors.getvalue())

    def test_prune_cli_reads_the_snapshot_and_keeps_reachable_digests(self):
        current = _digest("a")
        registry = _FakeRegistry({"metrics-exporter-latest": (current, [])})
        with tempfile.TemporaryDirectory(prefix="prune-replaced-test-") as directory:
            snapshot = Path(directory) / "before.json"
            snapshot.write_text(json.dumps([current]), encoding="utf-8")
            with (
                mock.patch.object(prune_replaced, "login", return_value=registry),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(prune_replaced.main(["prune", str(snapshot)]), 0)
        self.assertEqual(registry.deleted, [])


if __name__ == "__main__":
    unittest.main()
