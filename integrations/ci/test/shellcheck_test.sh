#!/usr/bin/env bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
# ShellCheck over the pull-request base helper (POSIX sh), the Action's scan.sh and the Bash tests, at the default
# severity (style). Exit 0 clean, 1 a finding, 2 cannot run: without ShellCheck the lint is not assessed and fails.
set -euo pipefail
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)
command -v shellcheck >/dev/null || { echo 'NOT ASSESSED: shellcheck is not on PATH' >&2; exit 2; }
shellcheck --version
cd "$root"
shellcheck -s sh integrations/ci/secruna-pr-base integrations/scan-action/secruna-pr-base
shellcheck -s bash integrations/scan-action/scan.sh integrations/scan-action/test/pr_weakening_test.sh \
    integrations/ci/test/prbase_helper_test.sh integrations/ci/test/shellcheck_test.sh \
    integrations/ci/test/private_sign_test.sh
echo 'shellcheck_test: helper, scan.sh and tests clean'
