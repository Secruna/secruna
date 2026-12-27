#!/bin/sh
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
# Online integration check. Supply release pins and CIRCLE_TOKEN before invoking this test.
set -eu
[ -n "${CIRCLE_TOKEN:-}" ] || { echo 'NOT ASSESSED: CIRCLE_TOKEN is not set' >&2; exit 2; }
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)
mkdir -p "$root/.cache"
work=$(mktemp -d "$root/.cache/orb-validation.XXXXXX")
trap 'rm -rf "$work"' 0
python3 "$root/integrations/circleci-orb/render.py" "$work/src"
sh "$root/integrations/circleci-orb/tool.sh" pack "$work/src" > "$work/orb.yml"
sh "$root/integrations/circleci-orb/tool.sh" validate "$work/orb.yml"
printf '%s\n' 'circleci_orb_validate_test: passed'
