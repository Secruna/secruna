#!/usr/bin/env bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
# Offline security tests: real Git objects, a recording fetch stub, fixed commit time; then a self-scan of the
# Action directory and the helper with negative controls. Usage: prbase_helper_test.sh SECRUNA_BINARY.
# Requires Bash, Git and jq. Exit 0 passed, 1 a case failed, 2 cannot run.
set -euo pipefail
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)
helper="$root/integrations/ci/secruna-pr-base"
secruna=${1:-}
[[ -n $secruna && -x $secruna ]] || { echo 'usage: prbase_helper_test.sh SECRUNA_BINARY' >&2; exit 2; }
secruna=$(CDPATH='' cd -- "$(dirname -- "$secruna")" && pwd)/$(basename -- "$secruna")
work=$(mktemp -d "${TMPDIR:-/tmp}/prbase-helper.XXXXXX")
trap 'rm -rf "$work"' EXIT
export HOME="$work" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
export GIT_AUTHOR_NAME=Alice GIT_AUTHOR_EMAIL=alice@example.com
export GIT_COMMITTER_NAME=Alice GIT_COMMITTER_EMAIL=alice@example.com
export GIT_AUTHOR_DATE=2026-12-01T00:00:00Z
export GIT_COMMITTER_DATE=$GIT_AUTHOR_DATE
export LC_ALL=C
[[ ! -e /tmp/pwned ]] || { echo 'test precondition: /tmp/pwned exists' >&2; exit 2; }
real_git=$(command -v git)
mkdir "$work/bin" "$work/repo"
cat > "$work/bin/git" <<'STUB'
#!/bin/sh
set -eu
if [ "$1" = fetch ]; then
    printf '%s\n' "$@" >> "$FETCH_LOG"
    [ "$FETCH_MODE" = success ] || exit 1
    : > "$FETCH_DONE"
    exit 0
fi
if [ "$1" = cat-file ] && [ "$2" = -e ] && [ "$FETCH_MODE" != local ] && [ ! -e "$FETCH_DONE" ]; then
    exit 1
fi
if [ "$1" = --literal-pathspecs ] && [ "$2" = ls-tree ] && [ "${TREE_FAIL:-0}" = 1 ]; then exit 1; fi
exec "$REAL_GIT" "$@"
STUB
chmod +x "$work/bin/git"
export REAL_GIT="$real_git" FETCH_LOG="$work/fetch" FETCH_DONE="$work/fetched" FETCH_MODE=local
export PATH="$work/bin:$PATH"
cd "$work/repo"
git init -q --template=
git -c core.hooksPath=/dev/null commit -q --allow-empty -m base
base=$(git rev-parse HEAD)
refused() {
    local status=0
    "$helper" "$@" >"$work/error" 2>&1 || status=$?
    [[ $status == 2 ]] || { echo "FAIL: expected exit 2, got $status"; exit 1; }
}
"$helper" "$base" "$work/empty" .secruna/baseline.json
jq -e --arg base "$base" '. == {schema:"secruna.pr-base/v1",base:$base,baseline:".secruna/baseline.json",files:[{path:".secruna/scan.yaml",present:false},{path:".secruna/baseline.json",present:false}]}' "$work/empty/.secruna-pr-base" >/dev/null
[[ ! -e $FETCH_LOG ]]
echo 'ok: absent configuration and selected baseline; local commit never fetched'
"$helper" "$base" "$work/no-baseline"
jq -e 'has("baseline") | not' "$work/no-baseline/.secruna-pr-base" >/dev/null
mkdir -p .secruna/rules
printf 'schema: secruna.scan-config/v1\n' > .secruna/scan.yaml
printf '{}\n' > .secruna/baseline.json
# shellcheck disable=SC2016 # hostile file names: the expansions and backticks must stay literal
names=('space name.yaml' 'quote"and'"'"'.yaml' '$(touch /tmp/pwned)' 'back`tick`.yaml')
for name in "${names[@]}"; do
    mkdir -p "$(dirname -- ".secruna/rules/$name")"
    # shellcheck disable=SC2016 # hostile file content: the command substitution must stay literal
    printf '%s\n' '$(touch /tmp/pwned)' > ".secruna/rules/$name"
done
ln -s ../scan.yaml .secruna/rules/link.yaml
git add .secruna
git -c core.hooksPath=/dev/null commit -qm files
base=$(git rev-parse HEAD)
"$helper" "$base" "$work/present" .secruna/baseline.json
jq -e '.files | length == 6 and all(.present)' "$work/present/.secruna-pr-base" >/dev/null
cmp .secruna/scan.yaml "$work/present/.secruna/scan.yaml"
cmp .secruna/baseline.json "$work/present/.secruna/baseline.json"
for name in "${names[@]}"; do
    cmp ".secruna/rules/$name" "$work/present/.secruna/rules/$name"
    jq -e --arg path ".secruna/rules/$name" '.files | any(.path == $path and .present)' "$work/present/.secruna-pr-base" >/dev/null
done
[[ ! -e $work/present/.secruna/rules/link.yaml && ! -e /tmp/pwned ]]
echo 'ok: present configuration, baseline, complete regular rule inventory and literal hostile names/content'
refused 'HEAD; rm -rf /' "$work/invalid"
for path in ../../etc/passwd /etc/passwd a..b .secruna-pr-base; do refused "$base" "$work/invalid" "$path"; done
refused 0123 "$work/invalid"
[[ ! -e $FETCH_LOG && ! -e $work/invalid ]]
echo 'ok: invalid base and baseline refused with exit 2 before Git or writes'
FETCH_MODE=success "$helper" "$base" "$work/fetched-base"
printf 'fetch\n--depth\n1\norigin\n%s\n' "$base" > "$work/expected-fetch"
cmp "$work/expected-fetch" "$FETCH_LOG"
echo 'ok: missing commit fetches exactly one base commit'
rm "$FETCH_DONE"
export FETCH_MODE=fail
refused "$base" "$work/fetch-failed"
[[ ! -e $work/fetch-failed/.secruna-pr-base ]]
export FETCH_MODE=local TREE_FAIL=1
refused "$base" "$work/tree-failed"
[[ ! -e $work/tree-failed/.secruna-pr-base ]]
unset TREE_FAIL
refused "$base" "$work/present"
[[ ! -e /tmp/pwned ]]
echo 'ok: fetch/tree errors and reused destination fail closed'
cmp "$helper" "$root/integrations/scan-action/secruna-pr-base"
echo 'ok: action helper byte-identical'

# Self-scan: the Action directory and the helper show nothing above info. An empty result is evidence only for
# a file the scanner evaluates, so each file gets a negative control: a bypass-flag line (rule SCN-702) appended
# to it must be reported. This scanner version reads shell scripts by extension only, so the helper is also
# scanned as a .sh copy; the extensionless helper and the composite action.yml are not read and are reported
# NOT ASSESSED. Each of those checks fails once the scanner reads the file, so that a real check replaces it.
scanrepo=$work/selfscan
mkdir -p "$scanrepo/ci"
cp -R "$root/integrations/scan-action" "$scanrepo/scan-action"
cp "$helper" "$scanrepo/ci/secruna-pr-base"
cp "$helper" "$scanrepo/ci/secruna-pr-base.sh"
git init -q --template= "$scanrepo"
bypass='claude --dangerously-skip-permissions -p review'
selfscan() { # selfscan NAME EXPECTED_EXIT
    local status=0
    git -C "$scanrepo" add -A
    "$secruna" scan "$scanrepo" --deterministic --fail-on low --min-severity info \
        --output "json=$work/$1.json" >"$work/$1.log" 2>&1 || status=$?
    [[ $status == "$2" ]] || { echo "FAIL: self-scan $1: expected exit $2, got $status"; exit 1; }
}
selfscan clean 0
jq -e '.run.complete and .run.units == 1 and .run.files_examined > 0 and .summary.total == 0' "$work/clean.json" >/dev/null
for path in scan-action/scan.sh ci/secruna-pr-base.sh; do
    jq -e --arg path "$path" 'all(.not_assessed[]; .path != $path)' "$work/clean.json" >/dev/null
done
jq -r '([.coverage[].rules[]] | unique) as $all | ([.not_assessed[] | select(.path == null) | .rule_id] | unique) as $off |
    "self-scan: \(.run.units) unit, \(.run.files_examined) files examined, \($all - $off | length) rules run " +
    "(not run: \($off | join(" "))), \(.summary.total) findings at info or above"' "$work/clean.json"
jq -r '.not_assessed[] | select(.path) | "NOT ASSESSED: \(.path): \(.rule_id) \(.reason)"' "$work/clean.json"
negative() { # negative FILE LINE EXPECTED_EXIT: append LINE to FILE, scan, restore FILE
    cp "$scanrepo/$1" "$work/saved"
    printf '%s\n' "$2" >> "$scanrepo/$1"
    selfscan "negative-${1//\//-}" "$3"
    cp "$work/saved" "$scanrepo/$1"
}
for path in scan-action/scan.sh ci/secruna-pr-base.sh; do
    negative "$path" "$bypass" 1
    jq -e --arg path "$path" 'any(.findings[]; .rule_id == "SCN-702" and .location.path == $path)' \
        "$work/negative-${path//\//-}.json" >/dev/null
    echo "ok: self-scan evaluates $path (negative control reported)"
done
negative ci/secruna-pr-base "$bypass" 0
echo 'NOT ASSESSED: ci/secruna-pr-base (extensionless script not read; its content is assessed as the .sh copy)'
negative scan-action/action.yml "      - run: $bypass
        shell: bash" 0
echo 'NOT ASSESSED: scan-action/action.yml (composite action not read by this scanner version)'
selfscan restored 0
echo 'ok: self-scan of the Action directory and the helper: nothing above info'
echo 'prbase_helper_test: all cases passed'
