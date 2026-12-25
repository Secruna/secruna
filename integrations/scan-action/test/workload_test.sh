#!/usr/bin/env bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
grep -Fq 'INPUT_UPLOAD: ${{ inputs.upload }}' "$here/action.yml"
work=$(mktemp -d "${TMPDIR:-/tmp}/secruna-workload-test.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"
cat >"$work/bin/secruna" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$@" >"$STUB_ARGS"
STUB
chmod +x "$work/bin/secruna"
run() {
 env -i PATH="$work/bin:$PATH" RUNNER_TEMP="$work" GITHUB_OUTPUT="$work/output" GITHUB_STEP_SUMMARY="$work/summary" STUB_ARGS="$work/args" INPUT_UPLOAD=true "$@" bash "$here/scan.sh" >"$work/log" 2>&1
}
if run; then echo 'FAIL: missing permission accepted'; exit 1; fi
grep -q 'permissions: id-token: write' "$work/log"
[[ ! -e "$work/args" ]]
run ACTIONS_ID_TOKEN_REQUEST_URL=https://oidc.test/token ACTIONS_ID_TOKEN_REQUEST_TOKEN='{{secret:bearer:1}}'
grep -qx -- '--upload' "$work/args"
grep -qx -- '--workload-identity' "$work/args"
grep -qx github "$work/args"
if grep -R -F '{{secret:bearer:1}}' "$work"; then exit 1; fi
printf 'PASS: workload upload flags and missing permissions: id-token: write\n'
