#!/usr/bin/env bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
# Offline security tests: real Git objects, a recording fetch stub, fixed commit time.
set -euo pipefail
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)
helper="$root/integrations/ci/secruna-pr-base"
mkdir -p "$root/.cache"
work=$(mktemp -d "$root/.cache/prbase-helper.XXXXXX")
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
names=('space name.yaml' 'quote"and'"'"'.yaml' '$(touch /tmp/pwned)' 'back`tick`.yaml')
for name in "${names[@]}"; do
    mkdir -p "$(dirname -- ".secruna/rules/$name")"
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
echo 'prbase_helper_test: all cases passed'
