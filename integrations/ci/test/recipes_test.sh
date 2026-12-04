#!/usr/bin/env bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)
exec python3 "$root/integrations/ci/test/fixtures/recipes.py" "$@"
