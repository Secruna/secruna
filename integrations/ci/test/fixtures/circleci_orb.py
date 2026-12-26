# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
"""Offline orb tests using the real scanner, helper and local Git fixture remote."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import xml.etree.ElementTree as ET

if not __debug__:
    # Every check below is an assert; -O or PYTHONOPTIMIZE would remove them and let any orb pass.
    sys.exit("circleci_orb.py: assertions are disabled (python -O or PYTHONOPTIMIZE); refusing to run")

ROOT = Path(__file__).resolve().parents[4]
ORB = ROOT / "integrations/circleci-orb"
FIXTURES = Path(__file__).resolve().parent
MODE, TARGET = sys.argv[1:]
assert MODE in ("local", "container"), "usage: circleci_orb_test.sh local BINARY | container IMAGE@sha256:DIGEST"
# Secret-shaped values are assembled at run time, never stored (testdata/README.md).
TOKEN = "".join(("gh", "p_", "A1b2C3d4" * 4, "Abcd"))
TEMPLATES = {"{{secret:github_token:1}}": TOKEN}
DIGEST_REF = re.compile(r"[a-z0-9.-]+(?::[0-9]+)?(?:/[a-z0-9._-]+)+@sha256:[0-9a-f]{64}")


def command(args, cwd=ROOT, env=None, want=0):
    p = subprocess.run(args, cwd=cwd, env=env, text=True, capture_output=True, timeout=180)
    assert p.returncode == want, f"{args[0]}: expected {want}, got {p.returncode}\n{p.stdout}{p.stderr}"
    return p


def images_pinned(text, want):
    """Every image value in block or flow YAML, on any registry, must be the one digest reference."""
    refs = [r.strip().strip("\"'") for r in re.findall(
        r"(?:^[ \t]*(?:-[ \t]+)?|[{,][ \t]*)[\"']?image[\"']?[ \t]*:[ \t]*([^\n,}#]*)", text, re.M)]
    return bool(refs) and all(DIGEST_REF.fullmatch(r) and r == want for r in refs)


def overlay(name, repo):
    """Copy a shared fixture tree; dot-NAME stands for .NAME so the fixture is inert in this repository."""
    for source in sorted((FIXTURES / name).rglob("*")):
        if source.is_file():
            parts = ["." + p[4:] if p.startswith("dot-") else p for p in source.relative_to(FIXTURES / name).parts]
            target = repo.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            text = source.read_text()
            for template, value in TEMPLATES.items():
                text = text.replace(template, value)
            assert "{{secret:" not in text, "unknown secret template in fixture"
            target.write_text(text)


with tempfile.TemporaryDirectory(prefix="orb-test-") as temporary:
    work = Path(temporary).resolve()
    home, bindir, repo, ctmp = work / "home", work / "bin", work / "repo", work / "ctmp"
    for path in (home, bindir, repo, ctmp):
        path.mkdir()
    env = dict(PATH=str(bindir) + os.pathsep + os.environ["PATH"], HOME=str(home), LC_ALL="C",
               TMPDIR=str(work), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_TERMINAL_PROMPT="0",
               GIT_AUTHOR_NAME="Alice", GIT_AUTHOR_EMAIL="alice@example.com",
               GIT_COMMITTER_NAME="Alice", GIT_COMMITTER_EMAIL="alice@example.com",
               GIT_AUTHOR_DATE="2026-12-01T00:00:00Z", GIT_COMMITTER_DATE="2026-12-01T00:00:00Z")
    # Render-only fixture pin, never evidence of a published image.
    image = "ghcr.io/secruna/secruna-ci@sha256:" + hashlib.sha256(b"orb fixture").hexdigest()
    if MODE == "local":
        scanner = str(Path(TARGET).resolve())
        version = command([scanner, "version"], env=env).stdout.split()[1]
        shutil.copyfile(ROOT / "integrations/ci/secruna-pr-base", bindir / "secruna-pr-base")
        (bindir / "secruna-pr-base").chmod(0o755)
    else:
        assert re.fullmatch(r"ghcr\.io/secruna/secruna-ci@sha256:[0-9a-f]{64}", TARGET)
        image, scanner = TARGET, "/usr/local/bin/secruna"
        version = command(["docker", "run", "--rm", "--pull=never", "--network=none",
                           "--entrypoint", scanner, image, "version"], env=env).stdout.split()[1]
    # Fixed date only for scan; version inspection still uses the real binary.
    (bindir / "secruna").write_text('#!/bin/sh\nif [ "$1" = scan ]; then\n  shift\n'
                                  f'  exec "{scanner}" scan --today 2026-12-01 --deterministic "$@"\n'
                                  f'fi\nexec "{scanner}" "$@"\n')
    (bindir / "secruna").chmod(0o755)
    pins = dict(env, SECRUNA_CI_IMAGE=image, SECRUNA_VERSION=version)
    rendered = work / "src"
    command(["python3", "-I", str(ORB / "render.py"), str(rendered)], env=pins)
    for key, value in (("SECRUNA_CI_IMAGE", ""), ("SECRUNA_CI_IMAGE", "image:latest"),
                       ("SECRUNA_CI_IMAGE", image[:-1] + "g"), ("SECRUNA_VERSION", ""),
                       ("SECRUNA_VERSION", "../bad"), ("SECRUNA_VERSION", "1.2.3\nrun: bad"),
                       ("SECRUNA_VERSION", "1.2.3-."), ("SECRUNA_VERSION", "01.2.3")):
        dest = work / "invalid"
        command(["python3", "-I", str(ORB / "render.py"), str(dest)], env=dict(pins, **{key: value}), want=2)
        assert not dest.exists(), "invalid pins emitted orb sources"
    packed = command(["sh", str(ORB / "tool.sh"), "pack", str(rendered)], env=env).stdout
    assert "@@" not in packed and "<<include(" not in packed
    assert re.findall(r"ghcr\.io/[^\s\"']+", packed) == [image]
    assert images_pinned(packed, image), "an image reference in the packed orb is not the pinned digest"
    # Negative controls: the check sees images on any registry, in block or flow style, and tags.
    for bad in ("\n      - image: cimg/base:current\n", "\n      - image: ubuntu\n",
                "\n    docker: [{image: cimg/base:current}]\n", "\n    machine:\n      image: ubuntu-2204:current\n",
                f"\n      - image: {image.replace('@', ':v1@')}\n", f"\n      - image: '{image[:-1]}'\n"):
        assert not images_pinned(packed + bad, image), f"image check missed {bad.strip()!r}"
    assert not images_pinned(packed.replace(image, "ghcr.io/secruna/secruna-ci:latest"), "ghcr.io/secruna/secruna-ci:latest")
    match = re.search(r"^\s+command: \|\n(( +)\S.*\n(?:\2.*\n|\n)*)", packed, re.M)
    assert match, "packed scan script absent"
    code = textwrap.dedent(match[1])
    assert "<< parameters." not in code, "parameter interpolation in shell source"
    script = work / "scan.sh"
    script.write_text(code)
    source = (rendered / "commands/scan.yml").read_text()
    job = (rendered / "jobs/scan.yml").read_text()
    for param in ("path", "fail-on", "format", "baseline", "version", "args", "base-branch"):
        assert f"  {param}:\n" in source and f"  {param}:\n" in job
        assert f"SECRUNA_{param.upper().replace('-', '_')}: << parameters.{param} >>" in source
        assert f"{param}: << parameters.{param} >>" in job
    assert "store_test_results:\n      path: secruna-reports/tests" in source
    assert "store_artifacts:\n      path: secruna-reports" in source
    print("ok: packed orb, seven environment parameters, report steps, every image a digest, rejected malformed pins")

    def git(*args):
        return command(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=repo, env=env).stdout.strip()

    def run(variables=None, want=0, path=None):
        shutil.rmtree(repo / "secruna-reports", ignore_errors=True)
        runenv = dict(env, SECRUNA_PATH=".", SECRUNA_FAIL_ON="high", SECRUNA_FORMAT="md,json,sarif",
                      SECRUNA_BASELINE="", SECRUNA_VERSION=version, SECRUNA_ARGS="--strict",
                      SECRUNA_BASE_BRANCH="main")
        runenv.update(variables or {})
        if MODE == "local":
            return command(["sh", str(path or script)], cwd=repo, env=runenv, want=want)
        # The container's /tmp is a host directory so that writes to it stay observable.
        args = ["docker", "run", "--rm", "--pull=never", "--network=none", "--user", f"{os.getuid()}:{os.getgid()}",
                "-v", f"{work}:{work}", "-v", f"{ctmp}:/tmp", "-w", str(repo), "--entrypoint", "sh"]
        runenv["PATH"] = str(bindir) + ":/usr/local/bin:/usr/bin:/bin"
        for key, value in runenv.items():
            args += ["-e", f"{key}={value}"]
        return command(args + [image, str(path or script)], env=env, want=want)

    def reports():
        out = repo / "secruna-reports"
        for name in ("scan.md", "scan.json", "scan.sarif", "tests/scan.xml"):
            assert (out / name).stat().st_size > 0
        return ET.parse(out / "tests/scan.xml"), json.loads((out / "scan.json").read_text())

    def failing():
        return {case.attrib["name"] for case in reports()[0].findall(".//testcase") if case.find("failure") is not None}

    git("init", "-q", "--template=", "-b", "main")
    overlay("clean", repo)
    git("add", ".")
    git("commit", "-qm", "base")
    git("remote", "add", "origin", str(repo))
    # The fixture remote stands in for the platform's server, so the simulated ownership mismatch is the clone's only.
    git("config", "remote.origin.uploadpack", "env -u GIT_TEST_ASSUME_DIFFERENT_OWNER git-upload-pack")
    pr = dict(CIRCLE_PULL_REQUEST="https://example.com/acme/pull/1")
    for variables in ({}, pr):
        run(variables)
        xml, result = reports()
        assert not xml.findall(".//failure") and not result["findings"]
    print("ok: clean fixture on branch and PR exits 0 with JUnit and three artefacts")
    shutil.rmtree(repo / "secruna-reports")
    git("checkout", "-qb", "change")
    overlay("weakening", repo)
    git("add", ".")
    git("commit", "-qm", "head")
    p = run(pr, want=1)
    xml, result = reports()
    assert {"SCN-701", "SCN-710"} <= failing()
    assert not result.get("suppressed")
    for report in (repo / "secruna-reports").rglob("*"):
        if report.is_file():
            assert TOKEN not in report.read_text(), "report leaked fixture secret"
    assert TOKEN not in p.stdout + p.stderr
    matcher = next(f["evidence"]["matcher"] for f in result["findings"] if f["rule_id"] == "SCN-101")
    assert "<redacted:" in matcher, "redaction fixture ineffective"
    print("ok: weakening fixture exit 1; hook SCN-701 and SCN-710 JUnit failures; reports redacted")
    # The image runs as a non-root user and the checkout may own the clone; git's own switch reproduces that
    # mismatch. Without the script's trust line git refuses the clone and no report exists.
    other_owner = dict(pr, GIT_TEST_ASSUME_DIFFERENT_OWNER="1")
    run(other_owner, want=1)
    assert {"SCN-701", "SCN-710"} <= failing()
    untrusted = work / "untrusted.sh"
    untrusted.write_text("".join(line for line in code.splitlines(True) if "safe.directory" not in line))
    assert untrusted.read_text() != code, "trust line absent"
    run(other_owner, want=2, path=untrusted)
    assert not (repo / "secruna-reports/tests/scan.xml").exists()
    print("ok: a clone owned by another user is scanned; without the trust line it exits 2 without reports")
    # path is a scan root below the repository; the watched paths stay repository-root relative.
    run(dict(pr, SECRUNA_PATH="docs"), want=1)
    assert "SCN-710" in failing() and "SCN-701" not in failing()
    run(dict(SECRUNA_PATH="docs"))
    assert not failing()
    print("ok: subdirectory path in a PR still reports SCN-710 for the root configuration")

    def deferred_run(variables, status):
        # Model ordinary on-success storage: neither upload is reached if scan fails.
        run(dict(variables, SECRUNA_DEFER_EXIT="1"))
        status_file = repo / ".secruna-orb-status"
        assert status_file.read_text() == f"{status}\n"
        if status != 2:
            reports()
            uploads = work / "uploads"
            shutil.rmtree(uploads, ignore_errors=True)
            shutil.copytree(repo / "secruna-reports/tests", uploads / "tests")
            shutil.copytree(repo / "secruna-reports", uploads / "artifacts")
            assert (uploads / "tests/scan.xml").is_file()
            assert (uploads / "artifacts/scan.json").is_file()
        scripts = re.findall(r"^\s+command: \|\n(( +)\S.*\n(?:\2.*\n|\n)*)", packed, re.M)
        assert len(scripts) == 2, "packed orb must restore the scan status after storage"
        finish = work / "finish.sh"
        finish.write_text(textwrap.dedent(scripts[1][0]))
        assert "SECRUNA_DEFER_EXIT: \"1\"" in source
        assert source.index("store_test_results:") < source.index("store_artifacts:") < source.index("name: Secruna Scan result")
        assert "when: always" in source.split("name: Secruna Scan result", 1)[1]
        command(["sh", str(finish)], cwd=repo, env=env, want=status)
        assert not status_file.exists(), "scan status must not carry over to another invocation"
        return finish

    finish = deferred_run(pr, 1)
    assert {"SCN-701", "SCN-710"} <= {
        case.attrib["name"] for case in ET.parse(work / "uploads/tests/scan.xml").findall(".//testcase")
        if case.find("failure") is not None}
    deferred_run({}, 0)
    deferred_run(dict(pr, SECRUNA_BASE_BRANCH=""), 2)
    for saved in (None, "", "bad\n", "256\n", "-1\n", "0\n1\n"):
        status_file = repo / ".secruna-orb-status"
        if saved is not None:
            status_file.write_text(saved)
        command(["sh", str(finish)], cwd=repo, env=env, want=2)
    # A previous success cannot survive an interrupted or failed new scan.
    status_file.write_text("0\n")
    deferred_run(dict(pr, SECRUNA_BASE_BRANCH=""), 2)
    print("ok: uploads precede restored exits 0/1/2; absent, malformed and stale status fail closed")
    # On a branch the same head config really does suppress the hook.
    run(want=0)
    assert "SCN-701" in {f["finding"]["rule_id"] for f in reports()[1]["suppressed"]}
    # An empty CIRCLE_PULL_REQUEST still selects the protected scan, never the plain one.
    run(dict(CIRCLE_PULL_REQUEST=""), want=1)
    assert {"SCN-701", "SCN-710"} <= failing()
    git("checkout", "-q", "--orphan", "unrelated")
    git("commit", "-qm", "unrelated")
    git("checkout", "-q", "change")
    for branch in ("", "-bad", "missing", "unrelated", "a" * 4097):
        p = run(dict(pr, SECRUNA_BASE_BRANCH=branch), want=2)
        if not branch:
            assert "CircleCI: base-branch is required for pull requests" in p.stderr
        assert not (repo / "secruna-reports/tests/scan.xml").exists()
    print("ok: empty base documented error; invalid/missing/oversized bases exit 2 without reports")

    # Baseline: a branch adds the hook and a baseline that covers it, without suppressions.
    git("checkout", "-q", "main")
    git("checkout", "-qb", "baselined")
    overlay("weakening", repo)
    (repo / ".secruna/scan.yaml").unlink()
    writer = work / "write-baseline.sh"
    writer.write_text("secruna scan --scope repo --write-baseline .secruna/baseline.json . >/dev/null\n")
    run(want=1, path=writer)
    assert TOKEN not in (repo / ".secruna/baseline.json").read_text()
    git("add", ".")
    git("commit", "-qm", "baseline")
    bl = dict(SECRUNA_BASELINE=".secruna/baseline.json")
    run(want=1)
    run(bl)
    assert not failing()
    # PR whose base holds the same baseline: the input reaches secruna-pr-base and its base copy applies.
    run(dict(pr, SECRUNA_BASE_BRANCH="baselined"), want=1)
    run(dict(pr, SECRUNA_BASE_BRANCH="baselined", **bl))
    assert not failing()
    # PR against a base without it: the head baseline is ignored and its addition is SCN-710.
    run(dict(pr, **bl), want=1)
    assert {"SCN-701", "SCN-710"} <= failing()
    print("ok: baseline applies on a branch, from the base copy in a PR, and a head-only baseline is ignored")

    # The target branch moves on after the fork: the merge base decides, not the tip of the branch.
    git("checkout", "-q", "-b", "moved", "main")
    git("checkout", "-q", "-b", "forked")
    (repo / "docs/README.md").write_text("# acme change\n")
    git("commit", "-qam", "fork")
    git("checkout", "-q", "moved")
    (repo / ".secruna").mkdir(exist_ok=True)
    (repo / ".secruna/scan.yaml").write_text((FIXTURES / "weakening/dot-secruna/scan.yaml").read_text())
    git("add", ".")
    git("commit", "-qm", "advance")
    git("checkout", "-q", "forked")
    run(dict(pr, SECRUNA_BASE_BRANCH="moved"))
    assert not failing()
    print("ok: a target branch that moved on after the fork is compared at the merge base")

    # Every documented switch, separator, format and threshold reaches the scanner.
    git("checkout", "-q", "change")
    for args in ("--strict", "--deterministic", "--no-color", "--verbose", "--quiet", "--experimental",
                 " --strict\t--quiet\n--no-color "):
        run(dict(pr, SECRUNA_ARGS=args), want=1)
        assert {"SCN-701", "SCN-710"} <= failing()
    run(dict(pr, SECRUNA_FORMAT="codequality json"), want=1)
    assert {p.name for p in (repo / "secruna-reports").iterdir()} == {"tests", "scan.codequality", "scan.json"}
    issues = json.loads((repo / "secruna-reports/scan.codequality").read_text())
    assert {"SCN-701", "SCN-710"} <= {issue["check_name"] for issue in issues}
    severities = {f["severity"] for f in json.loads((repo / "secruna-reports/scan.json").read_text())["findings"]}
    assert "high" in severities or "critical" in severities
    for level in ("critical", "high", "medium", "low", "none"):
        ranks = ("critical", "high", "medium", "low", "none")
        reached = level != "none" and bool(severities & set(ranks[:ranks.index(level) + 1]))
        run(dict(pr, SECRUNA_FAIL_ON=level), want=int(reached))
    git("checkout", "-q", "baselined")
    print("ok: every documented switch, the codequality format and every fail-on level")

    # Keep the injection destination inside the test directory as well as the literal /tmp target.
    sentinel = work / "pwned"
    tmp_sentinels = [Path("/tmp/pwned")] + ([ctmp / "pwned"] if MODE == "container" else [])
    prior = [s.stat() if s.exists() else None for s in tmp_sentinels]
    for args in (f"$(touch {sentinel})", "$(touch /tmp/pwned)", "`touch /tmp/pwned`", "--pr-base-dir=/tmp",
                 "--fail-on=none", "x" * 4097):
        p = run(dict(pr, SECRUNA_ARGS=args), want=2)
        assert not sentinel.exists() and args not in p.stdout + p.stderr
        assert [s.stat() if s.exists() else None for s in tmp_sentinels] == prior
    for key, value in (("SECRUNA_VERSION", "9.9.9"), ("SECRUNA_FORMAT", "bogus"),
                       ("SECRUNA_FORMAT", "   "), ("SECRUNA_FAIL_ON", "bogus"),
                       ("SECRUNA_PATH", ""), ("SECRUNA_BASELINE", "../bad"), ("SECRUNA_FORMAT", "," * 4096)):
        run(dict(pr, **{key: value}), want=2)
    # Repetition at the input bound: 455 switches in 4095 bytes still run the protected PR scan.
    run(dict(pr, SECRUNA_BASE_BRANCH="baselined", SECRUNA_ARGS="--strict " * 455, **bl))
    print("ok: literal injection and protected flags rejected; invalid and repeated inputs bounded")
    print(f"circleci_orb_test: passed ({MODE})")
