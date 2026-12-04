#!/usr/bin/env python3
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
"""Render ODK sources with explicit release pins; no downloads or dependencies."""
import os
from pathlib import Path
import re
import sys


def main():
    image = os.environ.get("SECRUNA_CI_IMAGE", "")
    version = os.environ.get("SECRUNA_VERSION", "")
    if len(sys.argv) != 2 or not re.fullmatch(r"ghcr\.io/secruna/secruna-ci@sha256:[0-9a-f]{64}", image):
        raise ValueError()
    number = r"(?:0|[1-9][0-9]*)"
    identifier = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
    match = re.fullmatch(rf"{number}\.{number}\.{number}(?:-({identifier}))?(?:\+{identifier})?", version)
    if len(version) > 128 or not match:
        raise ValueError()
    if any(part.isdigit() and len(part) > 1 and part.startswith("0") for part in (match[1] or "").split(".")):
        raise ValueError()
    source = Path(__file__).resolve().parent / "src"
    files = {}
    for path in sorted(source.rglob("*")):
        if path.is_file():
            text = path.read_text().replace("@@CI_IMAGE@@", image).replace("@@VERSION@@", version)
            if "@@" in text:
                raise ValueError()
            files[path.relative_to(source)] = text
    dest = Path(sys.argv[1])
    dest.mkdir()  # Never overwrite an earlier render.
    for relative, text in files.items():
        target = dest / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError):
        print("orb render: require a new destination and valid SECRUNA_CI_IMAGE/SECRUNA_VERSION pins", file=sys.stderr)
        sys.exit(2)
