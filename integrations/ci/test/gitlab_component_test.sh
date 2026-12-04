#!/usr/bin/env bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)
cd "$root"
export SECRUNA_COMPONENT_MODE=${1:-local}
export SECRUNA_COMPONENT_IMAGE=${2:-}
exec tools/go test -count=1 -run '^TestGitLabComponent$' -v ./integrations/ci/test
