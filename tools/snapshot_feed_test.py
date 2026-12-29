#!/usr/bin/env python3
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0

"""Exercise the snapshot feed guards with local, inert build fixtures."""

import base64
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile


ROOT = Path(__file__).resolve().parents[1]
FEED = b'{"payload":"eyJjbGllbnRfYWR2aXNvcmllcyI6fixture","signatures":[]}\n'
LOCK = "feed: sha256:" + hashlib.sha256(FEED).hexdigest() + "\nreason: fixture\n"
PLATFORMS = ("darwin_amd64", "darwin_arm64", "linux_amd64", "linux_arm64", "windows_amd64")
KEYS_OK = "SEC-7: ok, release key set: 0 test keys among 2 keys in 2 embedded files"
HOST_OS = platform.system().lower()
HOST_ARCH = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine().lower(), platform.machine().lower())
EMBEDS = "rules/SCN-101.yaml\ninternal/scan/feed/embedded/feed.dsse.json\n"
PIN = "@sha256:" + "a" * 64
GORELEASER = '      - "--build-arg=SOURCE_DATE_EPOCH={{ .CommitTimestamp }}"\n'
# A stand-in go: `list` prints the fixture's embed listings, `env` the host, anything else (version -m) fake/buildinfo.txt.
FAKE_GO = (
    "#!/bin/sh\n"
    'd=$(dirname "$0")\n'
    'case "$1" in\n'
    "list) for a; do last=$a; done\n"
    '  case "$last" in ./cmd/secruna) sed "s|^|$PWD/|" "$d/fake/deps.txt" ;; *) f=$d/fake/feedembed.$GOOS.txt; [ -f "$f" ] || f=$d/fake/feedembed.txt; cat "$f" ;; esac ;;\n'
    'env) case "$2" in GOHOSTOS) echo ' + HOST_OS + " ;; GOHOSTARCH) echo " + HOST_ARCH + " ;; esac ;;\n"
    '*) cat "$d/fake/buildinfo.txt" ;;\n'
    "esac\n"
)
BUILDINFO = "\tbuild\t-trimpath=true\n\tbuild\tCGO_ENABLED=0\n"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
COMMIT_UTC = "2026-12-01T09:00:00Z"
# A stand-in git (the sandbox of the checks may not create a repository): the files of fake/tracked.txt are
# tracked, HEAD is COMMIT, the commit time is COMMIT_UTC, and a remote exists unless fake/noremote does.
FAKE_GIT = (
    "#!/bin/sh\n"
    'd=$(dirname "$0")\n'
    'case "$1" in\n'
    'ls-files) for a; do f=$a; done; grep -qxF -- "${f#"$PWD/"}" "$d/fake/tracked.txt" ;;\n'
    "rev-parse) echo " + COMMIT + " ;;\n"
    'log) case "$*" in *%cI*) echo 2026-12-01T10:00:00+01:00 ;; *) echo ' + COMMIT_UTC + " ;; esac ;;\n"
    'ls-remote) [ ! -e "$d/fake/noremote" ] || exit 128; echo https://example.com/secruna.git ;;\n'
    "*) exit 64 ;;\n"
    "esac\n"
)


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
        self.write("go", FAKE_GO, executable=True)
        self.write("git", FAKE_GIT, executable=True)
        self.write("fake/tracked.txt", EMBEDS)
        self.write("fake/deps.txt", EMBEDS)
        self.write("fake/feedembed.txt", "feed.dsse.json\n")
        self.write("fake/buildinfo.txt", BUILDINFO)
        self.write("rules/SCN-101.yaml", "id: SCN-101\n")
        self.write(".goreleaser.yaml", GORELEASER)
        for name in ("integrations/docker/secruna.Dockerfile", "integrations/ci/Dockerfile"):
            self.write(name, "ARG BASE_IMAGE=example.com/base" + PIN + "\nFROM ${BASE_IMAGE}\n")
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
             f"GO={self.root / 'go'}", f"GIT={self.root / 'git'}","VERSION=fixture", "COMMIT=fixture", "DATE=2026-12-01"],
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
        self.write("internal/scan/feed/embedded/feed.dsse.json", b"")
        result = self.run_make("snapshot-binaries")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("embeds a feed, but feed.lock is none", result.stdout)
        for platform in PLATFORMS:
            self.write(self.binary(platform), b"no feed")
        result = self.run_make("snapshot-binaries")
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_none_rejects_a_feed_whatever_its_payload_starts_with(self):
        self.write("feed.lock", "feed: none\nreason: fixture\n")
        self.write("internal/scan/feed/embedded/feed.dsse.json", b"")
        real = json.loads((ROOT / "internal/scan/feed/embedded/feed.dsse.json").read_bytes())
        payload = base64.b64encode(b'{"entries":[]}').decode()
        envelope = json.dumps({**real, "payload": payload}, separators=(",", ":")).encode()
        for platform in PLATFORMS:
            self.write(self.binary(platform), b"no feed")
        for platform in PLATFORMS:
            with self.subTest(platform=platform):
                self.write(self.binary(platform), b"binary-prefix\x00" + envelope + b"\x00binary-suffix")
                result = self.run_make("snapshot-binaries")
                self.write(self.binary(platform), b"no feed")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("embeds a feed, but feed.lock is none", result.stdout)
        # The media type alone is a constant of the feed reader, present in every binary: not a feed.
        self.write(self.binary(PLATFORMS[0]), real["payloadType"].encode())
        result = self.run_make("snapshot-binaries")
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_binaries_built_with_other_flags_are_refused(self):
        cases = {
            "no trimpath": ("\tbuild\tCGO_ENABLED=0\n", "built without -trimpath"),
            "empty build info": ("", "built without -trimpath"),
            "testkeys tag": (BUILDINFO + "\tbuild\t-tags=testkeys\n", "built with the tag testkeys"),
            "testkeys among tags": (BUILDINFO + "\tbuild\t-tags=netgo,testkeys\n", "built with the tag testkeys"),
            "VCS stamp": (BUILDINFO + "\tbuild\tvcs.revision=" + COMMIT + "\n", "carries VCS stamps"),
        }
        for name, (info, message) in cases.items():
            with self.subTest(name=name):
                self.write("fake/buildinfo.txt", info)
                result = self.run_make("snapshot-binaries")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(message, result.stdout)

    def test_test_switch_or_missing_binary_is_refused(self):
        path = self.binary("windows_amd64")
        self.write(path, FEED + b"SECRUNA_TEST_CLOCK")
        result = self.run_make("snapshot-binaries")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("contains SECRUNA_TEST_", result.stdout)
        (self.root / path).unlink()
        result = self.run_make("snapshot-binaries")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("snapshot: 4 release binaries, want 5", result.stdout)

    def test_release_config_builds_without_vcs_stamp_or_tags(self):
        builds = (ROOT / ".goreleaser.yaml").read_text().split("\nbuilds:\n")[1].split("\nnotarize:")[0]
        lines = [line.strip() for line in builds.splitlines()]
        for flag in ("-trimpath", "-buildvcs=false", "-mod=readonly"):
            self.assertEqual(lines.count("- " + flag), 1, flag)
        settings = "\n".join(line for line in lines if not line.startswith("#"))
        self.assertNotIn("-buildvcs=true", settings)
        self.assertNotIn("tags", settings)

    def test_checkout_without_a_remote_stops_before_build(self):
        # GoReleaser then stamps "commit none" into a snapshot instead of failing.
        self.write("fake/noremote", "")
        result = self.run_make("snapshot")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertNotIn("BUILD_STARTED", result.stdout)
        self.assertIn("snapshot: this checkout has no git remote", result.stdout)

    def test_none_requires_an_empty_release_feed_source(self):
        self.write("feed.lock", "feed: none\nreason: fixture\n")
        source = self.root / "internal/scan/feed/embedded/feed.dsse.json"
        for name in ("feed source present", "feed source absent"):
            with self.subTest(name=name):
                if name == "feed source absent":
                    source.unlink()
                result = self.run_make("snapshot")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertNotIn("BUILD_STARTED", result.stdout)
                self.assertIn("feed.lock is none, but", result.stdout)
        source.write_bytes(b"")
        result = self.run_make("snapshot")
        self.assertIn("BUILD_STARTED", result.stdout)

    def test_release_build_must_embed_the_feed_from_the_locked_file(self):
        for listing in ("feed.gen.dsse.json\n", "", "feed.dsse.json feed.gen.dsse.json\n"):
            with self.subTest(listing=listing):
                self.write("fake/feedembed.txt", listing)
                result = self.run_make("snapshot")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertNotIn("BUILD_STARTED", result.stdout)
                self.assertIn("the release build embeds", result.stdout)

    def test_feed_embedding_is_checked_on_every_release_platform(self):
        for goos in ("darwin", "linux", "windows"):
            with self.subTest(goos=goos):
                listing = self.root / f"fake/feedembed.{goos}.txt"
                self.write(f"fake/feedembed.{goos}.txt", "feed.gen.dsse.json\n")
                result = self.run_make("snapshot-embeds")
                listing.unlink()
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(f"the release build embeds 'feed.gen.dsse.json' as its feed on {goos}/", result.stdout)

    def test_every_embedded_file_is_tracked(self):
        result = self.run_make("snapshot-embeds")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("2 embedded files, all tracked", result.stdout)
        self.write("web/dist/index.html", "<html></html>\n")
        self.write("fake/deps.txt", EMBEDS + "web/dist/index.html\n")
        result = self.run_make("snapshot")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertNotIn("BUILD_STARTED", result.stdout)
        self.assertIn("embedded but not tracked by git: " + str(self.root / "web/dist/index.html"), result.stdout)
        self.write("fake/deps.txt", "")
        result = self.run_make("snapshot-embeds")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("no embedded files listed", result.stdout)

    def host_archive(self, version, line):
        """Write the host's archive under version, holding a secruna that prints line for `secruna version`."""
        script = ("#!/bin/sh\n[ \"$1\" = version ] || exit 64\nprintf '%s\\n' '" + line + "'\n").encode()
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            info = tarfile.TarInfo("secruna")
            info.size, info.mode = len(script), 0o755
            tar.addfile(info, io.BytesIO(script))
        self.write(f"dist/release/secruna_{version}_{HOST_OS}_{HOST_ARCH}.tar.gz", buf.getvalue())

    def test_version_line_names_the_archive_version_commit_and_time(self):
        commit, utc = COMMIT, COMMIT_UTC
        version = "1.2.3-SNAPSHOT-abc1234"
        self.host_archive(version, f"secruna {version} (commit {commit}, built {utc}, rules 1)")
        result = self.run_make("snapshot-version")
        self.assertEqual(result.returncode, 0, result.stdout)
        cases = {
            "version flag lost": f"secruna 0.0.0-dev (commit {commit}, built {utc}, rules 1)",
            "other version": f"secruna 9.9.9 (commit {commit}, built {utc}, rules 1)",
            "commit flag lost": f"secruna {version} (commit unknown, built {utc}, rules 1)",
            "date flag lost": f"secruna {version} (commit {commit}, built unknown, rules 1)",
        }
        for name, line in cases.items():
            with self.subTest(name=name):
                self.host_archive(version, line)
                result = self.run_make("snapshot-version")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("snapshot: want 'secruna " + version, result.stdout)

    def test_version_check_of_a_windows_host_needs_no_unzip(self):
        self.write("go", FAKE_GO.replace("echo " + HOST_OS + " ;;", "echo windows ;;")
                   .replace("echo " + HOST_ARCH + " ;;", "echo amd64 ;;"), executable=True)
        self.write("nounzip/unzip", "#!/bin/sh\nexit 127\n", executable=True)
        path = str(self.root / "nounzip") + os.pathsep + os.environ["PATH"]
        cases = {"1.2.3": 0, "9.9.9": 1}
        for printed, failures in cases.items():
            with self.subTest(printed=printed), mock.patch.dict(os.environ, {"PATH": path}):
                line = f"secruna {printed} (commit {COMMIT}, built {COMMIT_UTC}, rules 1)"
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w") as archive:
                    archive.writestr("secruna.exe", f"#!/bin/sh\nprintf '%s\\n' '{line}'\n")
                self.write("dist/release/secruna_1.2.3_windows_amd64.zip", buf.getvalue())
                result = self.run_make("snapshot-version")
                self.assertEqual(result.returncode != 0, bool(failures), result.stdout)
                self.assertIn("snapshot: want 'secruna 1.2.3" if failures else "commit time present", result.stdout)

    def release_archives(self, extra=None, drop=None):
        """Write the five release archives; extra adds and drop removes one entry, given as (platform, name)."""
        for target in PLATFORMS:
            windows = target.startswith("windows")
            names = ["secruna.exe" if windows else "secruna", "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES"]
            if extra and extra[0] == target:
                names.append(extra[1])
            if drop and drop[0] == target:
                names.remove(drop[1])
            buf = io.BytesIO()
            if windows:
                with zipfile.ZipFile(buf, "w") as archive:
                    for name in names:
                        archive.writestr(zipfile.ZipInfo(name), b"fixture")
            else:
                with tarfile.open(fileobj=buf, mode="w:gz") as archive:
                    for name in names:
                        archive.addfile(tarfile.TarInfo(name))
            suffix = "zip" if windows else "tar.gz"
            self.write(f"dist/release/secruna_1.2.3_{target}.{suffix}", buf.getvalue())

    def test_archives_hold_the_release_files_and_nothing_else(self):
        self.release_archives()
        result = self.run_make("snapshot-archives")
        self.assertEqual(result.returncode, 0, result.stdout)
        cases = {
            "extra file in the zip": ({"extra": ("windows_amd64", "README.md")}, "holds 'LICENSE NOTICE README.md"),
            "notices missing in the zip": (
                {"drop": ("windows_amd64", "THIRD_PARTY_NOTICES")}, "holds 'LICENSE NOTICE secruna.exe'"),
            "extra file in a tar": ({"extra": ("linux_arm64", "README.md")}, "holds 'LICENSE NOTICE README.md"),
            "licence missing in a tar": (
                {"drop": ("darwin_arm64", "LICENSE")}, "holds 'NOTICE THIRD_PARTY_NOTICES secruna'"),
        }
        for name, (change, message) in cases.items():
            with self.subTest(name=name):
                self.release_archives(**change)
                result = self.run_make("snapshot-archives")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(message, result.stdout)

    def test_unreadable_or_missing_archive_is_refused(self):
        self.release_archives()
        archive = self.root / "dist/release/secruna_1.2.3_windows_amd64.zip"
        archive.write_bytes(b"not a zip")
        result = self.run_make("snapshot-archives")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("snapshot: cannot list", result.stdout)
        archive.unlink()
        result = self.run_make("snapshot-archives")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("snapshot: 4 archives, want 5", result.stdout)

    def test_archive_check_needs_no_unzip(self):
        self.release_archives()
        self.write("nounzip/unzip", "#!/bin/sh\nexit 127\n", executable=True)
        path = str(self.root / "nounzip") + os.pathsep + os.environ["PATH"]
        with mock.patch.dict(os.environ, {"PATH": path}):
            result = self.run_make("snapshot-archives")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("windows_amd64.zip: LICENSE NOTICE THIRD_PARTY_NOTICES secruna.exe", result.stdout)

    def test_snapshot_checks_the_archives(self):
        self.write("bin/goreleaser", "#!/bin/sh\nexit 0\n", executable=True)
        self.release_archives(extra=("windows_amd64", "README.md"))
        result = self.run_make("snapshot")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("holds 'LICENSE NOTICE README.md", result.stdout)

    def test_goreleaser_must_not_override_the_base_pin(self):
        result = self.run_make("snapshot-base-pins")
        self.assertEqual(result.returncode, 0, result.stdout)
        overrides = (
            '      - "--build-arg=BASE_IMAGE=example.com/base:latest"\n',
            '      - "--build-arg"\n      - "BASE_IMAGE=example.com/base:latest"\n',
            '      - "--build-arg BASE_IMAGE=example.com/base:latest"\n',
            '      ["--build-arg=SOURCE_DATE_EPOCH=0", "--build-arg=BASE_IMAGE=example.com/base:latest"]\n',
            '      - "--build-context=example.com/base=docker-image://example.com/other"\n',
        )
        for override in overrides:
            with self.subTest(override=override):
                self.write(".goreleaser.yaml", GORELEASER + override)
                result = self.run_make("snapshot-base-pins")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("overrides a Dockerfile build argument", result.stdout)
        (self.root / ".goreleaser.yaml").unlink()
        result = self.run_make("snapshot-base-pins")
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_every_release_image_has_reproducible_build_flags(self):
        config = (ROOT / ".goreleaser.yaml").read_text().split("\ndockers:\n")[1].split("\nhomebrew_casks:")[0]
        images = config.split("\n  - id: ")
        images[0] = images[0].removeprefix("  - id: ")
        self.assertEqual([image.splitlines()[0] for image in images],
                         ["secruna-linux-amd64", "secruna-linux-arm64", "secruna-ci-linux-amd64", "secruna-ci-linux-arm64"])
        for image in images:
            with self.subTest(image=image.splitlines()[0]):
                lines = [line.strip() for line in image.splitlines()]
                for flag in ("--no-cache", "--provenance=false", "--output=type=docker,rewrite-timestamp=true",
                             "--build-arg=SOURCE_DATE_EPOCH={{ .CommitTimestamp }}"):
                    self.assertEqual(lines.count(f'- "{flag}"'), 1, flag)

    def run_images(self, docker, builder=None):
        """make snapshot with images: a stand-in docker and a goreleaser that prints the builder it inherits."""
        self.write("docker", "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$(dirname \"$0\")/docker.log\"\n" + docker,
                   executable=True)
        self.write("bin/goreleaser", '#!/bin/sh\necho "BUILD_STARTED builder=${BUILDX_BUILDER:-}"\nexit 97\n',
                   executable=True)
        (self.root / "docker.log").unlink(missing_ok=True)
        env = {k: v for k, v in os.environ.items() if k != "BUILDX_BUILDER"}
        if builder is not None:
            env["BUILDX_BUILDER"] = builder
        result = subprocess.run(
            ["make", "snapshot", "PINS=true", f"DOCKER={self.root / 'docker'}",
             f"GO={self.root / 'go'}", f"GIT={self.root / 'git'}", "VERSION=fixture", "COMMIT=fixture", "DATE=2026-12-01"],
            cwd=self.root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30,
            check=False,
        )
        log = self.root / "docker.log"
        return result, log.read_text() if log.exists() else ""

    def test_images_build_on_a_docker_container_builder(self):
        # Docker 29 with the containerd image store refuses rewrite-timestamp on its default builder
        # ("exporter option rewrite-timestamp conflicts with unpack"); a docker-container builder accepts it.
        absent = 'case "$*" in "buildx inspect"*) exit 1 ;; esac\nexit 0\n'
        result, calls = self.run_images(absent)
        self.assertIn("BUILD_STARTED builder=secruna-snapshot", result.stdout)
        self.assertIn("buildx create --name secruna-snapshot --driver docker-container", calls)
        container = 'case "$*" in "buildx inspect"*) printf "Name: x\\nDriver:   docker-container\\n" ;; esac\n'
        result, calls = self.run_images(container, builder="ci-builder")
        self.assertIn("BUILD_STARTED builder=ci-builder", result.stdout)
        self.assertNotIn("buildx create", calls)
        # Negative controls: the default docker-driver builder, a builder that cannot be read and one that
        # cannot be created stop the snapshot before GoReleaser runs.
        for name, docker, builder in (
            ("docker driver", 'case "$*" in "buildx inspect"*) printf "Driver: docker\\n" ;; esac\n', "default"),
            ("unreadable named builder", absent, "ci-builder"),
            ("create fails", 'case "$*" in "buildx inspect"*|"buildx create"*) exit 1 ;; esac\n', None),
        ):
            with self.subTest(name):
                result, _ = self.run_images(docker, builder=builder)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertNotIn("BUILD_STARTED", result.stdout)
                self.assertIn("snapshot: buildx builder", result.stdout)

    def test_unpinned_text_in_a_comment_does_not_hide_a_pinned_base(self):
        self.write("integrations/docker/secruna.Dockerfile",
                   "# was sha256:UNPINNED before the pin\nARG BASE_IMAGE=example.com/base" + PIN + "\nFROM ${BASE_IMAGE}\n")
        result = self.run_make("snapshot-base-pins")
        self.assertEqual(result.returncode, 0, result.stdout)


if __name__ == "__main__":
    unittest.main()
