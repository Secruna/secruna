#!/usr/bin/env python3
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
"""Render the Dockerfile, or pipe.yml with --pipe-yml, only for a digest pin."""
import os
from pathlib import Path
import re
import sys

if sys.argv[1:] == ["--pipe-yml"]:
    variable, template, placeholder = "SECRUNA_PIPE_IMAGE", "pipe.yml", "@@PIPE_IMAGE@@"
    pattern = r"secruna/scan-pipe:[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}"
elif not sys.argv[1:]:
    variable, template, placeholder = "SECRUNA_CI_IMAGE", "Dockerfile.tmpl", "@@CI_IMAGE@@"
    pattern = r"ghcr\.io/secruna/secruna-ci@sha256:[0-9a-f]{64}"
else:
    print("usage: render.py [--pipe-yml]", file=sys.stderr)
    sys.exit(2)
pin = os.environ.get(variable, "")
if not re.fullmatch(pattern, pin):
    print(f"pipe render: missing or malformed {variable} pin", file=sys.stderr)
    sys.exit(2)
sys.stdout.write(Path(__file__).with_name(template).read_text().replace(placeholder, pin))
