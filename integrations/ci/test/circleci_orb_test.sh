#!/usr/bin/env bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)
python3 "$root/integrations/circleci-orb/test/status_test.py"
exec python3 "$root/integrations/circleci-orb/test/orb_test.py" "$@"
