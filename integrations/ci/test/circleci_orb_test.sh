#!/usr/bin/env bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)
# -I ignores PYTHON* variables (PYTHONOPTIMIZE would strip the assertions) and the script directory.
python3 -I "$root/integrations/circleci-orb/test/status_test.py"
exec python3 -I "$root/integrations/ci/test/fixtures/circleci_orb.py" "$@"
