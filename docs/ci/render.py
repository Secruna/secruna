#!/usr/bin/env python3
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
"""Render a prototype recipe after validating its release parameters."""
import os
from pathlib import Path
import re
import sys
import textwrap


def main():
    if len(sys.argv) not in (2, 3) or sys.argv[1] not in (
        "gitlab", "azure-pipelines", "bitbucket", "circleci"
    ) or (len(sys.argv) == 3 and sys.argv[2] != "--shell"):
        raise ValueError("usage: render.py SYSTEM [--shell]")
    here = Path(__file__).resolve().parent
    text = (here / (sys.argv[1] + ".md")).read_text()
    yaml = re.findall(r"^```yaml\n(.*?)^```$", text, re.M | re.S)
    if len(yaml) != 1:
        raise ValueError("expected one recipe")
    if len(sys.argv) == 2:
        image = os.environ.get("SECRUNA_CI_IMAGE", "")
        if not re.fullmatch(r"ghcr\.io/secruna/secruna-ci@sha256:[0-9a-f]{64}", image):
            raise ValueError("SECRUNA_CI_IMAGE must be a release image pinned by SHA-256")
        result = yaml[0].replace("@@CI_IMAGE@@", image)
    else:
        version = os.environ.get("SECRUNA_INSTALL_VERSION", "")
        digest = os.environ.get("SECRUNA_INSTALL_SHA256", "")
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?", version):
            raise ValueError("SECRUNA_INSTALL_VERSION must be a release version without v")
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("SECRUNA_INSTALL_SHA256 must contain 64 lowercase hexadecimal characters")
        bootstrap = re.findall(r"^```sh\n(.*?)^```$", (here / "README.md").read_text(), re.M | re.S)
        script = re.search(r"^ +(?:- \||- script: \||command: \|)\n(( +)\S.*\n(?:\2.*\n|\n)*)", yaml[0], re.M)
        if len(bootstrap) != 1 or script is None:
            raise ValueError("expected one bootstrap and one literal script")
        result = bootstrap[0].replace("@@INSTALL_VERSION@@", version).replace("@@INSTALL_SHA256@@", digest)
        result += "\n# Scan recipe\n" + textwrap.dedent(script[1]).replace(
            "trap 'rm -rf \"$work\"' 0", "trap 'rm -rf \"$work\" \"$install_work\"' 0"
        )
    if "@@" in result:
        raise ValueError("unresolved recipe parameter")
    sys.stdout.write(result)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError):
        print("recipe render: invalid arguments, missing document or missing/malformed release pins", file=sys.stderr)
        sys.exit(2)
