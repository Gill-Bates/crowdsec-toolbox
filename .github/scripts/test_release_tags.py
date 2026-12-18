#!/usr/bin/env python3
#
# .github/scripts/test_release_tags.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import release_notes
import release_tags

AMD64 = "sha256:" + "a" * 64
ARM64 = "sha256:" + "b" * 64
INDEX = "sha256:" + "c" * 64
IMAGE = "giiibates/crowdsec-toolbox"


def manifest_json(*descriptors: dict) -> str:
    return json.dumps({"digest": INDEX, "manifests": list(descriptors)})


def descriptor(architecture: str, digest: str, operating_system: str = "linux") -> dict:
    return {"digest": digest, "platform": {"architecture": architecture, "os": operating_system}}


class ReleaseTagParsingTest(unittest.TestCase):
    def test_arch_fragments_and_candidate_tags_do_not_block_latest(self):
        tags = [
            "abuse-reporter-2.0.0-amd64",
            "metrics-exporter-2.0.0-arm64",
            "abuse-reporter-candidate-123456",
            "metrics-exporter-latest",
        ]

        self.assertEqual(release_tags.newer_stable_release_tags("1.9.0", tags), [])

    def test_real_release_tag_from_either_tool_blocks_older_latest(self):
        self.assertEqual(
            release_tags.newer_stable_release_tags("1.9.0", ["metrics-exporter-2.0.0"]),
            ["metrics-exporter-2.0.0"],
        )

    def test_numeric_prerelease_identifiers_sort_numerically(self):
        self.assertGreater(
            release_tags.release_tag_key("abuse-reporter-1.2.3-rc.10"),
            release_tags.version_key("1.2.3-rc.2"),
        )

    def test_legacy_candidates_are_recognised_per_tool(self):
        self.assertTrue(release_tags.is_legacy_candidate("abuse-reporter-candidate-123456"))
        self.assertFalse(release_tags.is_legacy_candidate("abuse-reporter-candidate-x"))
        self.assertFalse(release_tags.is_legacy_candidate("other-candidate-123456"))


class ManifestVerificationTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="release-tags-test-")
        self.addCleanup(self.temp_dir.cleanup)
        self.digest_dir = Path(self.temp_dir.name)
        (self.digest_dir / "abuse-reporter-amd64").write_text(f"{AMD64}\n", encoding="utf-8")
        (self.digest_dir / "abuse-reporter-arm64").write_text(f"{ARM64}\n", encoding="utf-8")

    def test_json_manifest_includes_expected_platforms_and_ignores_attestations(self):
        output = manifest_json(
            descriptor("amd64", AMD64),
            descriptor("arm64", ARM64),
            descriptor("unknown", "sha256:" + "d" * 64, "unknown"),
        )

        self.assertEqual(
            release_tags.parse_manifest_inspection(output),
            (INDEX, {"linux/amd64": AMD64, "linux/arm64": ARM64}),
        )

    def test_dry_run_index_is_parsed_without_a_digest_field(self):
        output = json.dumps({"manifests": [descriptor("amd64", AMD64), descriptor("arm64", ARM64)]})
        self.assertEqual(release_tags.parse_dry_run_index(output), {"linux/amd64": AMD64, "linux/arm64": ARM64})
        for raw in ("<html>", "[]", '{"layers": []}'):
            with self.subTest(raw=raw), self.assertRaises(release_tags.ReleaseTagsError):
                release_tags.parse_dry_run_index(raw)

    def test_duplicate_platform_is_rejected(self):
        output = manifest_json(descriptor("amd64", AMD64), descriptor("amd64", ARM64))

        with self.assertRaisesRegex(release_tags.ReleaseTagsError, "duplicate platform"):
            release_tags.parse_manifest_inspection(output)

    def test_missing_architecture_is_rejected(self):
        expected = release_tags.expected_manifest(self.digest_dir, "abuse-reporter")

        with self.assertRaisesRegex(release_tags.ReleaseTagsError, "does not match"):
            release_tags.verify_manifest(expected, {"linux/amd64": AMD64}, "index")


class PublishReleaseTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="release-publish-test-")
        self.addCleanup(self.temp_dir.cleanup)
        self.digest_dir = Path(self.temp_dir.name)
        for tool in release_tags.TOOLS:
            (self.digest_dir / f"{tool}-amd64").write_text(f"{AMD64}\n", encoding="utf-8")
            (self.digest_dir / f"{tool}-arm64").write_text(f"{ARM64}\n", encoding="utf-8")
        self.expected = {"linux/amd64": AMD64, "linux/arm64": ARM64}
        self.events = []

    def publish(self, version, published=(), dry_entries=None, inspected=None):
        def dry_run(_image, tag, _sources):
            self.events.append(("dry-run", tag))
            return (dry_entries or {}).get(tag, self.expected)

        def create(_image, tag, sources):
            self.events.append(("create", tag, tuple(sources)))

        def inspect(reference):
            self.events.append(("inspect", reference))
            return (inspected or {}).get(reference, (INDEX, self.expected))

        def list_tags():
            self.events.append(("list-tags",))
            return list(published)

        def tag(_image, name, digest):
            self.events.append(("tag", name, digest))

        return release_tags.publish_release(
            IMAGE,
            version,
            self.digest_dir,
            dry_run=dry_run,
            create=create,
            inspect=inspect,
            list_tags=list_tags,
            tag=tag,
        )

    def writes(self):
        return [event[1] for event in self.events if event[0] in {"create", "tag"}]

    def test_both_indexes_are_dry_run_verified_before_any_write(self):
        self.assertTrue(self.publish("1.9.0"))
        first_write = next(i for i, event in enumerate(self.events) if event[0] == "create")
        dry_runs = [event[1] for event in self.events[:first_write] if event[0] == "dry-run"]
        self.assertEqual(dry_runs, ["abuse-reporter-1.9.0", "metrics-exporter-1.9.0"])
        self.assertEqual(
            self.writes(),
            ["abuse-reporter-1.9.0", "metrics-exporter-1.9.0", "abuse-reporter-latest", "metrics-exporter-latest"],
        )
        create = next(event for event in self.events if event[0] == "create")
        self.assertEqual(create[2], (f"{IMAGE}@{AMD64}", f"{IMAGE}@{ARM64}"))

    def test_dry_run_mismatch_writes_nothing(self):
        with self.assertRaisesRegex(release_tags.ReleaseTagsError, "does not match"):
            self.publish("1.9.0", dry_entries={"metrics-exporter-1.9.0": {"linux/amd64": AMD64}})
        self.assertEqual(self.writes(), [])

    def test_existing_version_tag_with_another_digest_is_replaced(self):
        self.assertTrue(self.publish("1.9.0", published=["abuse-reporter-1.9.0", "metrics-exporter-1.9.0"]))
        self.assertIn("abuse-reporter-1.9.0", self.writes())
        self.assertIn("metrics-exporter-1.9.0", self.writes())

    def test_read_back_mismatch_fails_before_latest(self):
        bad = {f"{IMAGE}:metrics-exporter-1.9.0": (INDEX, {"linux/amd64": AMD64})}
        with self.assertRaisesRegex(release_tags.ReleaseTagsError, "does not match"):
            self.publish("1.9.0", inspected=bad)
        self.assertNotIn("abuse-reporter-latest", self.writes())
        self.assertNotIn(("list-tags",), self.events)

    def test_latest_must_read_back_the_version_index(self):
        moved = {f"{IMAGE}:abuse-reporter-latest": (AMD64, self.expected)}
        with self.assertRaisesRegex(release_tags.ReleaseTagsError, "verified version index"):
            self.publish("1.9.0", inspected=moved)

    def test_older_stable_release_keeps_latest(self):
        self.assertFalse(self.publish("1.9.0", published=["metrics-exporter-2.0.0"]))
        self.assertEqual(self.writes(), ["abuse-reporter-1.9.0", "metrics-exporter-1.9.0"])

    def test_newer_prerelease_does_not_block_latest(self):
        self.assertTrue(self.publish("1.9.0", published=["metrics-exporter-2.0.0-rc.1"]))
        self.assertIn("metrics-exporter-latest", self.writes())

    def test_prerelease_gets_version_tags_but_not_latest(self):
        self.assertFalse(self.publish("1.9.0-rc.1"))
        self.assertEqual(self.writes(), ["abuse-reporter-1.9.0-rc.1", "metrics-exporter-1.9.0-rc.1"])
        self.assertNotIn(("list-tags",), self.events)

    def test_no_bare_latest_is_ever_written(self):
        self.publish("1.9.0")
        self.assertNotIn("latest", self.writes())
        self.assertTrue(all(name.split("-", 2)[0] in {"abuse", "metrics"} for name in self.writes()))

    def test_publish_command_writes_the_latest_output(self):
        environment = {
            "VERSION": "1.9.0",
            "DOCKERHUB_USERNAME": "owner",
            "DOCKERHUB_TOKEN": "token",
            "IMAGE_NAME": IMAGE,
            "DIGEST_DIR": str(self.digest_dir),
        }
        with (
            patch.dict("os.environ", environment),
            patch.object(release_tags, "_docker_login") as login,
            patch.object(release_tags, "_docker_logout") as logout,
            patch.object(release_tags, "publish_release", return_value=False),
            patch.object(release_tags, "write_outputs") as write_outputs,
        ):
            self.assertEqual(release_tags.run_publish(), 0)
        login.assert_called_once_with("owner", "token")
        logout.assert_called_once_with()
        write_outputs.assert_called_once_with({"latest_published": "false", "attest_matrix": '{"include": []}'})


class DockerCommandTest(unittest.TestCase):
    @staticmethod
    def completed(code: int, stdout: str = "", stderr: str = ""):
        return release_tags.subprocess.CompletedProcess(["docker"], code, stdout, stderr)

    def test_transient_failure_is_repeated_and_the_result_returned(self):
        results = [self.completed(1, stderr="toomanyrequests"), self.completed(0, stdout=" ok \n")]
        with (
            patch.object(release_tags.subprocess, "run", side_effect=results) as run,
            patch.object(release_tags.time, "sleep"),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(release_tags.docker_command(["buildx", "imagetools", "inspect", "x"]), "ok")
        self.assertEqual(run.call_count, 2)

    def test_persistent_failure_names_the_exit_code_and_the_error_tail(self):
        noisy = "line one\n" + "x" * 400 + "\nunauthorized: authentication required\n"
        with (
            patch.object(release_tags.subprocess, "run", return_value=self.completed(1, stderr=noisy)) as run,
            patch.object(release_tags.time, "sleep"),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(release_tags.ReleaseTagsError) as caught,
        ):
            release_tags.docker_command(["buildx", "imagetools", "create"])
        message = str(caught.exception)
        self.assertEqual(run.call_count, release_tags.DOCKER_ATTEMPTS)
        self.assertIn("exit code 1", message)
        self.assertTrue(message.endswith("unauthorized: authentication required"))
        self.assertNotIn("line one", message)

    def test_a_timeout_is_not_repeated(self):
        timeout = release_tags.subprocess.TimeoutExpired(["docker"], 180)
        with (
            patch.object(release_tags.subprocess, "run", side_effect=timeout) as run,
            self.assertRaises(release_tags.ReleaseTagsError),
        ):
            release_tags.docker_command(["buildx", "imagetools", "inspect", "x"])
        self.assertEqual(run.call_count, 1)


class FragmentCleanupTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="release-fragments-test-")
        self.addCleanup(self.temp_dir.cleanup)
        self.intent_dir = Path(self.temp_dir.name)

    def test_valid_intents_are_read_and_invalid_names_rejected(self):
        (self.intent_dir / "abuse-reporter-amd64").write_text("x", encoding="utf-8")
        (self.intent_dir / "metrics-exporter-arm64").write_text("x", encoding="utf-8")
        self.assertEqual(
            release_tags.parse_fragment_intents(self.intent_dir),
            [("abuse-reporter", "amd64"), ("metrics-exporter", "arm64")],
        )
        (self.intent_dir / "other-amd64").write_text("x", encoding="utf-8")
        with self.assertRaisesRegex(release_tags.ReleaseTagsError, "unexpected fragment intent"):
            release_tags.parse_fragment_intents(self.intent_dir)

    def test_missing_intent_directory_means_nothing_to_delete(self):
        self.assertEqual(release_tags.parse_fragment_intents(self.intent_dir / "absent"), [])
        with patch.dict("os.environ", {"INTENT_DIR": str(self.intent_dir / "absent")}, clear=True):
            self.assertEqual(release_tags.run_delete_fragments(), 0)

    def test_deleted_and_absent_fragments_pass_other_status_fails(self):
        intents = [("abuse-reporter", "amd64"), ("metrics-exporter", "arm64")]
        with (
            patch.object(release_tags, "dockerhub_token", return_value="jwt"),
            patch.object(release_tags, "_request_json", side_effect=[(204, None), (404, None)]) as request,
        ):
            deleted = release_tags.delete_fragments("owner", "token", "1.9.0", intents)
        self.assertEqual(deleted, ["abuse-reporter-1.9.0-amd64"])
        self.assertEqual(request.call_args_list[1].kwargs["method"], "DELETE")
        self.assertTrue(request.call_args_list[1].args[0].endswith("/tags/metrics-exporter-1.9.0-arm64"))
        with (
            patch.object(release_tags, "dockerhub_token", return_value="jwt"),
            patch.object(release_tags, "_request_json", return_value=(200, {"detail": "x"})),
        ):
            release_tags.delete_fragments("owner", "token", "1.9.0", intents[:1])
        with (
            patch.object(release_tags, "dockerhub_token", return_value="jwt"),
            patch.object(release_tags, "_request_json", side_effect=release_tags.ReleaseTagsError("HTTP 403")),
            self.assertRaises(release_tags.ReleaseTagsError),
        ):
            release_tags.delete_fragments("owner", "token", "1.9.0", intents)


OLD = "sha256:" + "1" * 64
NEW = "sha256:" + "2" * 64
CLEAN_VERDICT = (
    "✅ No HIGH/CRITICAL findings with a fix available (unfixed, not blocking: 0 CRITICAL, 0 HIGH; ignored: 0)"
)
CRITICAL_VERDICT = "⚠️ 1 CRITICAL, 0 HIGH with a fix available (unfixed, not blocking: 0 CRITICAL, 0 HIGH; ignored: 0)"
OTHER = "sha256:" + "3" * 64


class FakeHub:
    """Serves the tag listing in pages of two and records deletions."""

    def __init__(self, tags, overrides=None):
        self.tags = dict(tags)
        self.overrides = overrides or {}
        self.deleted = []

    def __call__(self, url, **kwargs):
        method = kwargs.get("method")
        path, _, query = url.partition("?")
        if method == "DELETE":
            tag = path.rsplit("/", 1)[1]
            self.deleted.append(tag)
            del self.tags[tag]
            return 204, None
        if not query:
            return (200 if path.rsplit("/", 1)[1] in self.tags else 404), None
        page = int(query.partition("&page=")[2] or 1)
        if page in self.overrides:
            status, payload = self.overrides[page]
            if isinstance(payload, Exception):
                raise payload
            return status, payload
        names = sorted(self.tags)
        following = f"{path}?page_size=100&page={page + 1}" if page * 2 < len(names) else None
        results = [{"name": n, "digest": self.tags[n]} for n in names[(page - 1) * 2 : page * 2]]
        return 200, {"results": results, "next": following}


PUBLISHED = {
    "abuse-reporter-1.2.0": OLD,
    "abuse-reporter-1.3.3": OLD,
    "abuse-reporter-1.3.3-arm64": OLD,
    "abuse-reporter-1.3.4": NEW,
    "abuse-reporter-1.3.4-amd64": OLD,
    "abuse-reporter-1.3.4-rc.1": OLD,
    "abuse-reporter-latest": NEW,
    "abuse-reporter-candidate-123456": OLD,
    "metrics-exporter-1.3.3": OLD,
    "metrics-exporter-1.3.4": OTHER,
    "metrics-exporter-latest": OTHER,
    "sha256-abc.sig": OLD,
    "edge": OLD,
}


class ReleasePruneTest(unittest.TestCase):
    def prune(self, version, tags, overrides=None):
        hub = FakeHub(tags, overrides)
        output = io.StringIO()
        with (
            patch.object(release_tags, "_request_json", hub),
            patch.object(release_tags, "dockerhub_token", return_value="hub-jwt"),
            patch.object(release_tags, "PRUNE_POLL_SECONDS", 0),
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(output),
        ):
            release_tags.prune_releases("owner", "secret-pat", version)
        self.assertNotIn("secret-pat", output.getvalue())
        return hub.deleted

    def test_only_older_releases_and_legacy_candidates_are_deleted_across_pages(self):
        self.assertEqual(
            self.prune("1.3.4", PUBLISHED),
            [
                "abuse-reporter-1.2.0",
                "abuse-reporter-1.3.3",
                "abuse-reporter-1.3.3-arm64",
                "abuse-reporter-1.3.4-rc.1",
                "abuse-reporter-candidate-123456",
                "metrics-exporter-1.3.3",
            ],
        )

    def test_rerun_of_an_older_release_deletes_nothing(self):
        self.assertEqual(self.prune("1.3.3", PUBLISHED), [])

    def test_prerelease_deletes_nothing(self):
        self.assertEqual(self.prune("1.4.0-rc.1", {**PUBLISHED, "abuse-reporter-1.4.0-rc.1": OLD}), [])

    def test_unexpected_answers_delete_nothing(self):
        cases = {
            "server error on a later page": {2: (0, release_tags.ReleaseTagsError("HTTP 500"))},
            "missing results": {1: (200, {"next": None})},
            "foreign next link": {1: (200, {"results": [], "next": "https://example.org/x"})},
        }
        for name, overrides in cases.items():
            with self.subTest(name), self.assertRaises(release_tags.ReleaseTagsError):
                self.prune("1.3.4", PUBLISHED, overrides)

    def test_unverified_publication_of_either_tool_deletes_nothing(self):
        for tag, digest in (("abuse-reporter-latest", OLD), ("metrics-exporter-latest", None)):
            tags = {**PUBLISHED, tag: digest}
            with self.subTest(tag=tag), self.assertRaisesRegex(release_tags.ReleaseTagsError, "not one verified"):
                self.prune("1.3.4", tags)


class PushedDigestParsingTest(unittest.TestCase):
    def test_extracts_digest_reported_by_successful_push(self):
        output = f"latest: digest: {AMD64} size: 1234\n"
        self.assertEqual(release_tags.parse_push_digest(output), AMD64)

    def test_rejects_push_output_without_one_digest(self):
        with self.assertRaisesRegex(release_tags.ReleaseTagsError, "one image digest"):
            release_tags.parse_push_digest("The push refers to repository [example/image]\n")

    def push_environment(self, root: Path) -> dict[str, str]:
        return {
            "IMAGE_NAME": "example/image",
            "IMAGE_TAG": "abuse-reporter-1.0.0-amd64",
            "EXPECTED_IMAGE_ID": AMD64,
            "DIGEST_FILE": str(root / "digests" / "abuse-reporter-amd64"),
        }

    def test_push_command_records_the_digest_of_the_push_for_the_scanned_image(self):
        with tempfile.TemporaryDirectory(prefix="release-push-digest-test-") as directory:
            environment = self.push_environment(Path(directory))
            calls: list[list[str]] = []

            def fake_docker(arguments, **_):
                calls.append(arguments)
                return AMD64 if arguments[0] == "image" else f"tag: digest: {OTHER} size: 1"

            with patch.dict("os.environ", environment), patch.object(release_tags, "docker_command", fake_docker):
                release_tags.run_push_image()

            self.assertEqual(Path(environment["DIGEST_FILE"]).read_text(encoding="utf-8"), OTHER)
            self.assertEqual([call[0] for call in calls], ["image", "push"])

    def test_push_command_refuses_a_tag_that_no_longer_names_the_scanned_image(self):
        with tempfile.TemporaryDirectory(prefix="release-push-digest-test-") as directory:
            environment = self.push_environment(Path(directory))
            calls: list[list[str]] = []

            def fake_docker(arguments, **_):
                calls.append(arguments)
                return OTHER

            with (
                patch.dict("os.environ", environment),
                patch.object(release_tags, "docker_command", fake_docker),
                self.assertRaisesRegex(release_tags.ReleaseTagsError, "expected the scanned image"),
            ):
                release_tags.run_push_image()

            self.assertEqual([call[0] for call in calls], ["image"])
            self.assertFalse(Path(environment["DIGEST_FILE"]).exists())


class PublishedImageResolutionTest(unittest.TestCase):
    def test_resolves_every_platform_and_reports_a_tool_without_image(self):
        first = release_tags.TOOLS[0]

        def digest(char):
            return "sha256:" + char * 64

        def inspect(reference):
            if reference.startswith(f"hub/img:{first}-"):
                return digest("a"), {"linux/amd64": digest("b"), "linux/arm64": digest("c")}
            raise release_tags.ReleaseTagsError("not found")

        rows, problems = release_tags.resolve_published("hub/img", inspect)
        self.assertEqual({row["arch"] for row in rows}, {"amd64", "arm64"})
        self.assertEqual({row["tool"] for row in rows}, {first})
        self.assertEqual(len(problems), len(release_tags.TOOLS) - 1)

    def test_incomplete_platform_set_is_a_problem(self):
        rows, problems = release_tags.resolve_published(
            "hub/img", lambda _: ("sha256:" + "a" * 64, {"linux/amd64": "sha256:" + "b" * 64})
        )
        self.assertEqual(rows, [])
        self.assertEqual(len(problems), len(release_tags.TOOLS))

    def test_cleanup_never_selects_attestation_tags(self):
        tags = {"sha256-" + "a" * 64: "sha256:" + "d" * 64}
        for tool in release_tags.TOOLS:
            tags[f"{tool}-1.0.2"] = tags[f"{tool}-latest"] = "sha256:" + "e" * 64
        self.assertEqual(release_tags.select_deletions("1.0.2", tags), [])


class ReleaseNotesCompositionTest(unittest.TestCase):
    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory(prefix="release-notes-test-")
        self.addCleanup(temp_dir.cleanup)
        self.root = Path(temp_dir.name)
        self.trivy = [("abuse-reporter/amd64", self.write_report("abuse.json"))]

    def write_report(self, name: str, vulnerabilities: list[dict] | None = None) -> Path:
        result = {
            "Target": "image (debian 13)",
            "Class": "os-pkgs",
            "Packages": [{"Name": "libc6"}, {"Name": "zlib1g"}],
        }
        if vulnerabilities:
            result["Vulnerabilities"] = vulnerabilities
        lang = {"Target": "Python", "Class": "lang-pkgs", "Packages": [{"Name": "httpx"}]}
        path = self.root / name
        path.write_text(json.dumps({"SchemaVersion": 2, "Results": [result, lang]}), encoding="utf-8")
        return path

    def test_combines_both_version_sections_and_appends_cloc(self):
        abuse = """## [1.0.2] - 2026-11-19

- `New` Abuse Reporter release entry.
- `Security` Abuse Reporter security entry.

## [1.0.1] - 2026-09-25
- Previous release content.
"""
        metrics = """## [1.0.2] - 2026-11-19

- `New` Metrics Exporter release entry.
- `Fix` Metrics Exporter fix.

## [1.0.1] - 2026-09-25
- Previous release content.
"""

        notes = release_notes.compose_release_notes(
            "1.0.2", {"abuse-reporter": abuse, "metrics-exporter": metrics}, "1 file, 2 lines", self.trivy
        )

        self.assertIn("## [1.0.2] - 2026-11-19", notes)
        self.assertLess(notes.index("### Abuse Reporter"), notes.index("### Metrics Exporter"))
        self.assertLess(notes.index("### Metrics Exporter"), notes.index("### Security Scan (Trivy)"))
        self.assertLess(notes.index("### Security Scan (Trivy)"), notes.index("### Code Statistics (cloc)"))
        self.assertIn(f"| `abuse-reporter/amd64` | {CLEAN_VERDICT} | 3 |", notes)
        self.assertIn("`Security` Abuse Reporter security entry.", notes)
        self.assertIn("`Fix` Metrics Exporter fix.", notes)
        self.assertIn("1 file, 2 lines", notes)
        self.assertNotIn("Previous release content", notes)

    def test_collapsed_previous_versions_stay_out_of_the_notes(self):
        def changelog(entry: str) -> str:
            return (
                f"## [1.0.3] - 2026-11-19\n\n- `New` {entry}\n\n"
                '<details markdown="1">\n<summary>Previous versions...</summary>\n\n'
                "## [1.0.2] - 2026-11-01\n\n- Old entry.\n\n</details>\n"
            )

        notes = release_notes.compose_release_notes(
            "1.0.3",
            {"abuse-reporter": changelog("Abuse"), "metrics-exporter": changelog("Metrics")},
            "cloc table",
            self.trivy,
        )

        self.assertNotIn("details", notes)
        self.assertNotIn("Previous versions", notes)
        self.assertNotIn("Old entry", notes)
        self.assertIn("cloc table", notes)

    def test_requires_matching_release_dates(self):
        abuse = "## [1.0.2] - 2026-11-19\n\n- `New` Abuse Reporter entry."
        metrics = "## [1.0.2] - 2026-11-20\n\n- `New` Metrics Exporter entry."

        with self.assertRaisesRegex(release_notes.ReleaseNotesError, "different release dates"):
            release_notes.compose_release_notes(
                "1.0.2", {"abuse-reporter": abuse, "metrics-exporter": metrics}, "1 file, 2 lines", self.trivy
            )

    def test_requires_cloc_output(self):
        changelog = "## [1.0.2] - 2026-11-19\n\n- `New` Release entry."

        with self.assertRaisesRegex(release_notes.ReleaseNotesError, "cloc output is empty"):
            release_notes.compose_release_notes(
                "1.0.2", {"abuse-reporter": changelog, "metrics-exporter": changelog}, "  \n", self.trivy
            )

    def test_reports_findings_per_image(self):
        finding = {
            "Severity": "CRITICAL",
            "VulnerabilityID": "CVE-2026-0001",
            "PkgName": "libc6",
            "FixedVersion": "2.42",
        }
        trivy = [*self.trivy, ("metrics-exporter/arm64", self.write_report("metrics.json", [finding]))]
        changelog = "## [1.0.2] - 2026-11-19\n\n- `New` Release entry."
        notes = release_notes.compose_release_notes(
            "1.0.2", {"abuse-reporter": changelog, "metrics-exporter": changelog}, "cloc", trivy
        )
        self.assertIn(f"| `metrics-exporter/arm64` | {CRITICAL_VERDICT} | 3 |", notes)

    def test_rejects_missing_or_empty_trivy_evidence(self):
        changelog = "## [1.0.2] - 2026-11-19\n\n- `New` Release entry."
        empty = self.root / "empty.json"
        empty.write_text(json.dumps({"SchemaVersion": 2, "Results": []}), encoding="utf-8")
        for label, trivy in (
            ("missing", [("x/amd64", self.root / "absent.json")]),
            ("no packages", [("x/amd64", empty)]),
            ("none given", []),
        ):
            with self.subTest(label), self.assertRaises(release_notes.ReleaseNotesError):
                release_notes.compose_release_notes(
                    "1.0.2", {"abuse-reporter": changelog, "metrics-exporter": changelog}, "cloc", trivy
                )


if __name__ == "__main__":
    unittest.main()
