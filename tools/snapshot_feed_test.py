#!/usr/bin/env python3
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0

"""Exercise the snapshot feed guards with local, inert build fixtures."""

import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
FEED = b'{"payload":"eyJjbGllbnRfYWR2aXNvcmllcyI6fixture","signatures":[]}\n'
LOCK = "feed: sha256:" + hashlib.sha256(FEED).hexdigest() + "\nreason: fixture\n"
PLATFORMS = ("darwin_amd64", "darwin_arm64", "linux_amd64", "linux_arm64", "windows_amd64")
KEYS_OK = "SEC-7: ok, release key set: 0 test keys among 2 keys in 2 embedded files"


def fake_checks(output, code):
    """A stand-in for the repository checks binary that prints output and exits with code."""
    return f"#!/bin/sh\n[ \"$1\" = structure ] || exit 64\nprintf '%s\\n' '{output}'\nexit {code}\n"


class SnapshotFeedTest(unittest.TestCase):
    def setUp(self):
        (ROOT / ".cache").mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=ROOT / ".cache")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.write("Makefile", (ROOT / "Makefile").read_bytes())
        self.write("go.mod", "module example.test/fixture\ntoolchain go1.27.4\n")
        self.write("web/package.json", "{}\n")
        self.write("feed.lock", LOCK)
        self.write("internal/scan/feed/embedded/feed.dsse.json", FEED)
        self.write("bin/goreleaser", "#!/bin/sh\necho BUILD_STARTED\nexit 97\n", executable=True)
        self.write("go", "#!/bin/sh\nprintf '\tbuild\t-trimpath=true\\n'\n", executable=True)
        self.write(".cache/bin/repo-checks", fake_checks(KEYS_OK, 0), executable=True)
        for platform in PLATFORMS:
            self.write(self.binary(platform), b"binary-prefix\x00" + FEED + b"\x00binary-suffix")

    def write(self, name, data, executable=False):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode() if isinstance(data, str) else data)
        if executable:
            path.chmod(0o755)

    def binary(self, platform):
        name = "secruna.exe" if platform.startswith("windows") else "secruna"
        return f"dist/release/secruna_{platform}/{name}"

    def run_make(self, target):
        return subprocess.run(
            ["make", target, "PINS=true", "SNAPSHOT_SKIP=docker",
             f"GO={self.root / 'go'}", "VERSION=fixture", "COMMIT=fixture", "DATE=2026-12-01"],
            cwd=self.root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30,
            check=False,
        )

    def test_pinned_feed_reaches_build(self):
        result = self.run_make("snapshot")
        self.assertIn("BUILD_STARTED", result.stdout)

    def test_release_key_set_check_passes_and_prints_line(self):
        result = self.run_make("snapshot-keys")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn(KEYS_OK, result.stdout)

    def test_release_key_set_check_fails_closed(self):
        cases = {
            "test key found": ("SEC-7: FAIL, 1 violations: release key set: 1 test keys among 2 keys in 2 embedded files", 1),
            "no SEC-7 line": ("R1: ok", 0),
            "ok line but check failed": (KEYS_OK, 1),
            "check could not run": (KEYS_OK, 2),
            "development key set": ("SEC-7: ok, development key set: 0 test keys among 2 keys in 2 embedded files", 0),
            "tagged build": ("SEC-7: ok, release key set with tags testkeys: 0 test keys among 2 keys", 0),
            "not assessed": ("SEC-7: ok, release key set: 0 test keys among 0 keys in 0 embedded files", 0),
        }
        for name, (output, code) in cases.items():
            with self.subTest(name=name):
                self.write(".cache/bin/repo-checks", fake_checks(output, code), executable=True)
                result = self.run_make("snapshot-keys")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("snapshot: release key set", result.stdout)

    def test_test_key_stops_snapshot_before_build(self):
        self.write(".cache/bin/repo-checks",
                   fake_checks("SEC-7: FAIL, 1 violations: release key set: 1 test keys among 1 keys", 1),
                   executable=True)
        result = self.run_make("snapshot")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertNotIn("BUILD_STARTED", result.stdout)

    def test_bad_lock_or_source_stops_before_build(self):
        cases = {
            "absent lock": None,
            "unknown state": "feed: unknown\n",
            "empty digest": "feed: sha256:\n",
            "short digest": "feed: sha256:abcd\n",
            "nonhex digest": "feed: sha256:" + "z" * 64 + "\n",
            "mismatch": "feed: sha256:" + "0" * 64 + "\n",
            "duplicate": LOCK + LOCK,
            "trailing garbage": LOCK.replace("\nreason:", " garbage\nreason:"),
            "unknown field": LOCK + "unexpected: value\n",
            "missing source": LOCK,
            "empty source": LOCK,
        }
        for name, lock in cases.items():
            with self.subTest(name=name):
                self.write("internal/scan/feed/embedded/feed.dsse.json", FEED)
                if lock is None:
                    (self.root / "feed.lock").unlink()
                else:
                    self.write("feed.lock", lock)
                source = self.root / "internal/scan/feed/embedded/feed.dsse.json"
                if name == "missing source":
                    source.unlink()
                elif name == "empty source":
                    source.write_bytes(b"")
                result = self.run_make("snapshot")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertNotIn("BUILD_STARTED", result.stdout)
                if name in ("absent lock", "duplicate", "trailing garbage", "unknown field"):
                    message = "feed.lock is absent or malformed"
                elif name in ("empty digest", "short digest", "nonhex digest"):
                    message = "invalid SHA-256 digest"
                elif name in ("missing source", "empty source"):
                    message = "release feed is absent or empty"
                elif name == "mismatch":
                    message = "release feed differs from feed.lock"
                else:
                    message = "unknown state"
                self.assertIn(message, result.stdout)

    def test_each_binary_must_embed_exact_pinned_envelope(self):
        result = self.run_make("snapshot-binaries")
        self.assertEqual(result.returncode, 0, result.stdout)
        for platform in PLATFORMS:
            with self.subTest(platform=platform):
                path = self.binary(platform)
                for content in (b"no feed", FEED.replace(b"fixture", b"changed")):
                    self.write(path, content)
                    result = self.run_make("snapshot-binaries")
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertIn("does not embed the pinned feed", result.stdout)
                self.write(path, FEED)

    def test_none_still_rejects_embedded_feed(self):
        self.write("feed.lock", "feed: none\nreason: fixture\n")
        result = self.run_make("snapshot-binaries")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("embeds a feed, but feed.lock is none", result.stdout)
        for platform in PLATFORMS:
            self.write(self.binary(platform), b"no feed")
        result = self.run_make("snapshot-binaries")
        self.assertEqual(result.returncode, 0, result.stdout)


if __name__ == "__main__":
    unittest.main()
