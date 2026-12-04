#!/bin/sh
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)
cd "$root"
export PIPE_TEST_MODE=${1:-local}
export PIPE_TEST_IMAGE=${2:-}
exec tools/go test -race -count=1 -v ./integrations/bitbucket-pipe
