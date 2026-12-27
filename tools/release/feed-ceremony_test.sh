#!/bin/bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")/../.."
script=${1:?Usage: feed-ceremony_test.sh ABSOLUTE-CEREMONY-SCRIPT}
unset GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE GIT_OBJECT_DIRECTORY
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
# A symlink must not lead the key directory into a repository, directly or through "..".
ln -s "$PWD/tools" "$stub/link"
refuse 'key directory inside git' --key-dir "$stub/link/ceremony-keys" --date 2026-12-01
refuse 'without parent references' --key-dir "$stub/link/../ceremony-keys" --date 2026-12-01 < /dev/null
[[ ! -e $PWD/ceremony-keys ]] || { echo 'FAIL: key directory created inside git'; exit 1; }
# These variables name a work tree or a git directory that the path check cannot see.
for name in GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE GIT_OBJECT_DIRECTORY; do
  (export "$name=$stub"; refuse "unset $name" --key-dir "$stub/keys" --date 2026-12-01 < /dev/null)
done
# Only the signing helper may read the passwords. A copy of the script runs against stand-ins that log
# their standard input; the last one, gitleaks, ends the run.
tree=$stub/tree
mkdir -p "$tree/tools/release" "$tree/secruna/tools" "$tree/secruna/bin"
cp "$script" "$tree/tools/release/feed-ceremony.sh"
log='{ echo "[${0##*/}]"; cat; } >> "$STDIN_LOG"'
printf '#!/bin/sh\n%s\n' "$log" > "$tree/secruna/tools/pins.sh"
printf '#!/bin/sh\n%s\nexit 1\n' "$log" > "$tree/secruna/bin/gitleaks"
printf '#!/bin/sh\n%s\ncp "$SIGNER" "$3"\n' "$log" > "$tree/tools/workspace-go"
printf '#!/bin/sh\nread -r root; read -r feed\n{ echo "[${0##*/}]"; echo "$root"; echo "$feed"; } >> "$STDIN_LOG"\n' > "$stub/signer"
chmod 700 "$tree/secruna/tools/pins.sh" "$tree/secruna/bin/gitleaks" "$tree/tools/workspace-go" "$stub/signer"
if printf '%s\n' '{{secret:ceremony:1}}' '{{secret:ceremony:2}}' surplus |
  STDIN_LOG=$stub/stdin.log SIGNER=$stub/signer "$tree/tools/release/feed-ceremony.sh" --key-dir "$stub/keys" --date 2026-12-01; then
  echo 'FAIL: the failure of the last stand-in was ignored'; exit 1
fi
want=$(printf '%s\n' '[pins.sh]' '[workspace-go]' '[feedsign]' '{{secret:ceremony:1}}' '{{secret:ceremony:2}}' '[gitleaks]')
got=$(cat "$stub/stdin.log")
[[ "$got" == "$want" ]] || { printf 'FAIL: a command other than the signing helper read the passwords:\n%s\n' "$got"; exit 1; }
refuse 'root validity' --dry-run --root-days 1827
refuse 'root validity' --dry-run --root-days 1826
# Each maximum must independently pass validation and reach the OpenSSL preflight.
PATH=$stub/bin:$PATH refuse '/opt/homebrew/opt/openssl@3/bin' --key-dir "$stub/keys" --date 2026-12-01 --root-days 1825 --signing-days 1
PATH=$stub/bin:$PATH refuse '/opt/homebrew/opt/openssl@3/bin' --key-dir "$stub/keys" --date 2026-12-01 --root-days 1 --signing-days 400
refuse 'signing validity' --dry-run --signing-days 401
refuse 'root validity' --dry-run --root-days 0
refuse 'signing validity' --dry-run --signing-days invalid
refuse 'existing or inaccessible key directory' --key-dir /tmp --date 2026-12-01
refuse 'unknown option' --unknown
# The dry run needs OpenSSL >= 3; on macOS that is the Homebrew build.
for dir in /opt/homebrew/opt/openssl@3/bin /usr/local/opt/openssl@3/bin; do
  if [[ -x $dir/openssl ]]; then PATH=$dir:$PATH; break; fi
done
printf '%s\n' '{{secret:ceremony:1}}' '{{secret:ceremony:1}}' |
  refuse 'root and signing passwords must differ' --key-dir "$stub/shared-password" --date 2026-12-01
[[ ! -e $stub/shared-password ]] || { echo 'FAIL: refused passwords left a key directory'; exit 1; }
before=$(git status --porcelain --untracked-files=all)
check_output() {
  printf '%s\n' "$output"
  for expected in 'embedded feed signature, certification and schema verified' \
    'testkeys build refused' 'altered root refused' 'absent material refused' 'public-only status verified' \
    'feed ceremony: verification complete'; do
    [[ "$output" == *"$expected"* ]] || { echo "FAIL: missing $expected"; exit 1; }
  done
}
output=$(GOFLAGS=-tags=testkeys "$script" --dry-run 2>&1) || { printf '%s\n' "$output"; exit 1; }
check_output
# Exercise the same allow-list, directory scan and verification for file provisioning.
# Only throw-away passwords and keys are used; the owner checkout must stay unchanged.
output=$(printf '%s\n' '{{secret:ceremony:1}}' '{{secret:ceremony:2}}' |
  "$script" --key-dir "$stub/custody" --date 2026-12-01 2>&1) || { printf '%s\n' "$output"; exit 1; }
check_output
for key in root feed; do
  if [[ $key == root ]]; then
    correct='{{secret:ceremony:1}}'; incorrect='{{secret:ceremony:2}}'
  else
    correct='{{secret:ceremony:2}}'; incorrect='{{secret:ceremony:1}}'
  fi
  printf '%s\n' "$correct" | openssl pkey -in "$stub/custody/$key.pem" -passin stdin -pubout -out /dev/null 2>/dev/null ||
    { echo 'FAIL: custody password did not decrypt its key'; exit 1; }
  if printf '%s\n' "$incorrect" | openssl pkey -in "$stub/custody/$key.pem" -passin stdin -pubout -out /dev/null 2>/dev/null; then
    echo 'FAIL: other custody password decrypted the key'; exit 1
  fi
done
[[ "$(git status --porcelain --untracked-files=all)" == "$before" ]] || { echo 'FAIL: owner tree changed'; exit 1; }
echo 'PASS: refusals, passwords read by the signing helper only, OpenSSL preflight, both ceremony modes, separate passwords, public-only status, gitleaks, owner tree unchanged'
