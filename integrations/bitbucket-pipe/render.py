#!/usr/bin/env python3
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
"""Render the Dockerfile only when the release supplies a digest pin."""
import os
from pathlib import Path
import re
import sys

pin = os.environ.get("SECRUNA_CI_IMAGE", "")
if not re.fullmatch(r"ghcr\.io/secruna/secruna-ci@sha256:[0-9a-f]{64}", pin):
    print("pipe render: missing or malformed CI image digest", file=sys.stderr)
    sys.exit(2)
sys.stdout.write(Path(__file__).with_name("Dockerfile.tmpl").read_text().replace("@@CI_IMAGE@@", pin))
