#!/bin/bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")/../.."
script=${1:?Usage: feed-ceremony_test.sh ABSOLUTE-CEREMONY-SCRIPT}
refuse() {
  local expected=$1; shift
  local output
  if output=$("$script" "$@" 2>&1); then
    echo 'FAIL: ceremony accepted invalid input'; exit 1
  fi
  [[ "$output" == *"$expected"* ]] || { printf 'FAIL: wrong refusal, want %s, got:\n%s\n' "$expected" "$output"; exit 1; }
}
# A stand-in for the LibreSSL that macOS ships: the ceremony must name the fix, and
# refusals that do not need OpenSSL must not depend on which one is first on PATH.
stub=$(mktemp -d "${TMPDIR:-/tmp}/ceremony-test.XXXXXXXX")
trap 'rm -rf "$stub"' EXIT
mkdir "$stub/bin"
printf '#!/bin/sh\necho "LibreSSL 3.3.6"\n' > "$stub/bin/openssl"
chmod 700 "$stub/bin/openssl"
PATH=$stub/bin:$PATH refuse '/opt/homebrew/opt/openssl@3/bin' --key-dir "$stub/keys" --date 2026-12-01
[[ ! -e $stub/keys ]] || { echo 'FAIL: key directory created before the OpenSSL check'; exit 1; }
PATH=$stub/bin:$PATH refuse 'existing or inaccessible key directory' --key-dir "$stub/bin" --date 2026-12-01
refuse 'key directory inside git' --key-dir "$PWD/ceremony-keys" --date 2026-12-01
refuse 'root validity' --dry-run --root-days 1827
refuse 'signing validity' --dry-run --signing-days 401
refuse 'root validity' --dry-run --root-days 0
refuse 'signing validity' --dry-run --signing-days invalid
refuse 'existing or inaccessible key directory' --key-dir /tmp --date 2026-12-01
refuse 'unknown option' --unknown
# The dry run needs OpenSSL >= 3; on macOS that is the Homebrew build.
for dir in /opt/homebrew/opt/openssl@3/bin /usr/local/opt/openssl@3/bin; do
  if [[ -x $dir/openssl ]]; then PATH=$dir:$PATH; break; fi
done
before=$(git status --porcelain --untracked-files=all)
output=$(GOFLAGS=-tags=testkeys "$script" --dry-run 2>&1) || { printf '%s\n' "$output"; exit 1; }
printf '%s\n' "$output"
for expected in 'embedded feed signature, certification and schema verified' \
  'testkeys build refused' 'altered root refused' 'public-only status verified' \
  'feed ceremony: verification complete'; do
  [[ "$output" == *"$expected"* ]] || { echo "FAIL: missing $expected"; exit 1; }
done
[[ "$(git status --porcelain --untracked-files=all)" == "$before" ]] || { echo 'FAIL: owner tree changed'; exit 1; }
echo 'PASS: refusals, OpenSSL preflight, dry-run verification, public-only status, gitleaks, owner tree unchanged'
