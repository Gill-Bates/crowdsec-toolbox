#!/usr/bin/env python3
#
# .github/scripts/test_private_wheels.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#

"""Contracts of this repository around the shared private_wheels.py: pins, locks and per-tool staging."""

import re
import tempfile
import unittest
from pathlib import Path

import check_lock
import private_wheels
import stage_wheels

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ("crowdsec-abuse-reporter", "crowdsec-metrics-exporter")
DOCKERFILES = [ROOT / ".github/docker/Dockerfile.wheels", *(ROOT / tool / "docker/Dockerfile" for tool in TOOLS)]


def pins(name: str) -> set[str]:
    return {m[1] for path in DOCKERFILES if (m := re.search(rf"^ARG {name}=(\S+)$", path.read_text(), re.MULTILINE))}


class RepositoryPinsTest(unittest.TestCase):
    def test_builder_and_both_runtime_images_share_one_python_base(self):
        self.assertEqual(len(pins("PYTHON_IMAGE")), 1)
        self.assertTrue(all("@sha256:" in pin for pin in pins("PYTHON_IMAGE")))
        self.assertEqual(sum(1 for path in DOCKERFILES if "ARG PYTHON_IMAGE=" in path.read_text()), len(DOCKERFILES))

    def test_both_runtime_images_share_one_uv_image(self):
        self.assertEqual(len(pins("UV_IMAGE")), 1)

    def test_locks_agree_with_each_other_and_with_their_manifests(self):
        locks = [ROOT / tool / "uv.lock" for tool in TOOLS]
        self.assertTrue(private_wheels.expected_distributions(locks, "gillbates-"))
        for tool in TOOLS:
            private_wheels.requirements(ROOT / tool / "uv.lock", ROOT / tool / "pyproject.toml", "gillbates-")

    def test_offline_lock_check_accepts_the_locks_and_rejects_a_changed_manifest(self):
        for tool in TOOLS:
            self.assertEqual(check_lock.check(ROOT / tool), [], tool)
        manifest = (ROOT / TOOLS[0] / "pyproject.toml").read_text()
        changes = {
            "public pin": ('"pytest==', '"pytest==0'),
            "git tag": ("@gillbates-logging-v", "@gillbates-logging-v9"),
            "version": ('version = "', 'version = "9'),
            "added dependency": ("dev = [\n", 'dev = [\n    "added==1.0",\n'),
            "unsupported shape": ('"pytest==', '"pytest>='),
        }
        for label, (old, new) in changes.items():
            with self.subTest(label), tempfile.TemporaryDirectory(prefix="check-lock-test-") as temp:
                self.assertIn(old, manifest)
                (Path(temp) / "pyproject.toml").write_text(manifest.replace(old, new, 1))
                (Path(temp) / "uv.lock").write_bytes((ROOT / TOOLS[0] / "uv.lock").read_bytes())
                self.assertEqual(check_lock.main([temp]), 1)

    def test_wheel_build_requirements_are_pinned_hashed_and_wired(self):
        reqs_path = ROOT / ".github/docker/wheel-build-requirements.txt"
        dockerignore = (ROOT / ".github/docker/Dockerfile.wheels.dockerignore").read_text()
        dockerfile = (ROOT / ".github/docker/Dockerfile.wheels").read_text()

        # Fold backslash line continuations so each requirement and its hashes sit on one line.
        logical_lines = re.sub(r"\\\n\s*", " ", reqs_path.read_text()).splitlines()
        entries: dict[str, list[str]] = {}
        for raw in logical_lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            self.assertRegex(parts[0], r"^[A-Za-z0-9._-]+==[^=]+$", line)
            hashes = [part for part in parts[1:] if part.startswith("--hash=sha256:")]
            self.assertTrue(hashes, f"missing --hash=sha256: for {parts[0]}")
            self.assertEqual(len(hashes), len(parts) - 1, f"unexpected token in {line}")
            for entry in hashes:
                self.assertRegex(entry, r"^--hash=sha256:[0-9a-f]{64}$", line)
            name = parts[0].split("==", 1)[0].lower()
            entries[name] = hashes

        self.assertTrue({"setuptools", "wheel", "cython", "mypy"}.issubset(entries))
        self.assertIn("!.github/docker/wheel-build-requirements.txt", dockerignore.splitlines())
        self.assertIn("--require-hashes", dockerfile)
        self.assertIn("--no-build-isolation", dockerfile)
        self.assertIn("/ctx/.github/docker/wheel-build-requirements.txt", dockerfile)


class StageWheelsTest(unittest.TestCase):
    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory(prefix="stage-wheels-test-")
        self.addCleanup(temp_dir.cleanup)
        self.root = Path(temp_dir.name)
        self.artifact = self.root / "artifact"
        (self.artifact / "wheels").mkdir(parents=True)
        self.lock = ROOT / TOOLS[1] / "uv.lock"
        for line in private_wheels.expected_distributions([ROOT / tool / "uv.lock" for tool in TOOLS], "gillbates-"):
            name, _, version = line.partition("==")
            self.wheel(name, version)

    def wheel(self, name: str, version: str, tag: str = "cp314-cp314-linux_x86_64") -> Path:
        path = self.artifact / "wheels" / f"{name.replace('-', '_')}-{version}-{tag}.whl"
        path.write_bytes(b"wheel")
        return path

    def expected_names(self) -> set[str]:
        return {
            f"{name.replace('-', '_')}-{version}"
            for name, _, version in (
                line.partition("==") for line in private_wheels.expected_distributions(self.lock, "gillbates-")
            )
        }

    def test_selects_exactly_the_wheels_of_the_tool(self):
        names = stage_wheels.stage(self.artifact, self.root / "out", self.lock)

        self.assertEqual({"-".join(n.split("-")[:2]) for n in names}, self.expected_names())
        self.assertEqual({p.name for p in (self.root / "out").iterdir()}, set(names))
        self.assertLess(len(names), len(list((self.artifact / "wheels").iterdir())))

    def test_a_missing_wheel_fails(self):
        next(iter(sorted((self.artifact / "wheels").glob("gillbates_logging-*")))).unlink()

        with self.assertRaisesRegex(ValueError, "gillbates-logging==.* matches 0 wheels"):
            stage_wheels.stage(self.artifact, self.root / "out", self.lock)

    def test_an_ambiguous_wheel_fails(self):
        self.wheel(
            "gillbates-logging",
            private_wheels.expected_distributions(self.lock, "gillbates-")[2].split("==")[1],
            "py3-none-any",
        )

        with self.assertRaisesRegex(ValueError, "matches 2 wheels"):
            stage_wheels.stage(self.artifact, self.root / "out", self.lock)

    def test_an_existing_output_directory_fails(self):
        (self.root / "out").mkdir()

        with self.assertRaisesRegex(ValueError, "already exists"):
            stage_wheels.stage(self.artifact, self.root / "out", self.lock)


if __name__ == "__main__":
    unittest.main()
