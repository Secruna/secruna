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
if [ "$1" = --literal-pathspecs ] && [ "$2" = ls-tree ] && [ -n "${TREE_FLOOD:-}" ]; then exec cat "$TREE_FLOOD"; fi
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
# Sentinel "pwned" is relative: an evaluation would create it in the helper's working directory inside $work,
# which this test can write on every platform; /tmp/pwned is checked as well.
touch pwned && [[ -e pwned ]] && rm pwned
# shellcheck disable=SC2016 # hostile file names: the expansions and backticks must stay literal
names=('space name.yaml' 'quote"and'"'"'.yaml' '$(touch /tmp/pwned)' 'back`tick`.yaml' '$(touch pwned)' '`touch pwned`')
for name in "${names[@]}"; do
    mkdir -p "$(dirname -- ".secruna/rules/$name")"
    # shellcheck disable=SC2016 # hostile file content: the command substitutions must stay literal
    printf '%s\n' '$(touch /tmp/pwned)' '$(touch pwned)' '`touch pwned`' > ".secruna/rules/$name"
done
no_sentinel() { [[ ! -e /tmp/pwned && -z $(find "$work" -name pwned) ]]; }
ln -s ../scan.yaml .secruna/rules/link.yaml
git add .secruna
git -c core.hooksPath=/dev/null commit -qm files
base=$(git rev-parse HEAD)
"$helper" "$base" "$work/present" .secruna/baseline.json
jq -e '.files | length == 8 and all(.present)' "$work/present/.secruna-pr-base" >/dev/null
cmp .secruna/scan.yaml "$work/present/.secruna/scan.yaml"
cmp .secruna/baseline.json "$work/present/.secruna/baseline.json"
for name in "${names[@]}"; do
    cmp ".secruna/rules/$name" "$work/present/.secruna/rules/$name"
    jq -e --arg path ".secruna/rules/$name" '.files | any(.path == $path and .present)' "$work/present/.secruna-pr-base" >/dev/null
done
[[ ! -e $work/present/.secruna/rules/link.yaml ]]
no_sentinel
echo 'ok: present configuration, baseline, complete regular rule inventory and literal hostile names/content'
refused 'HEAD; rm -rf /' "$work/invalid"
for path in ../../etc/passwd /etc/passwd a/../b .. ./.. .secruna/.. //etc/passwd .secruna-pr-base ./.secruna-pr-base \
    . ./ a/ 'a:b.json' 'a\b.json'; do
    refused "$base" "$work/invalid" "$path"
done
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
no_sentinel
echo 'ok: fetch/tree errors and reused destination fail closed'

# Baseline spellings: "." components and repeated slashes are spelled as Git lists the path; ".." is refused only
# as a path component, so a name such as base..json stays valid.
for spelling in ./.secruna/baseline.json ././.secruna//baseline.json .secruna/./baseline.json; do
    rm -rf "$work/spelling"
    "$helper" "$base" "$work/spelling" "$spelling"
    jq -e '.baseline == ".secruna/baseline.json" and
        any(.files[]; .path == ".secruna/baseline.json" and .present)' "$work/spelling/.secruna-pr-base" >/dev/null
done
rm -rf "$work/spelling"
"$helper" "$base" "$work/spelling" .secruna/base..json
jq -e '.baseline == ".secruna/base..json" and
    any(.files[]; .path == ".secruna/base..json" and (.present | not))' "$work/spelling/.secruna-pr-base" >/dev/null
echo 'ok: baseline spellings normalised; ".." refused only as a path component'

# Listing bound: a tree listing above 1 MiB is refused even when every record would be skipped.
printf '120000 blob %s\t.secruna/rules/l\0' "$(git rev-parse HEAD:.secruna/scan.yaml)" > "$work/flood"
for _ in $(seq 15); do cat "$work/flood" "$work/flood" > "$work/flood2"; mv "$work/flood2" "$work/flood"; done
TREE_FLOOD=$work/flood refused "$base" "$work/flooded"
[[ ! -e $work/flooded/.secruna-pr-base ]]
echo 'ok: tree listing above its byte bound refused'

# A configuration or baseline that is not a regular file at the base is refused, never recorded as absent.
nonregular() { # nonregular SETUP_FUNCTION [baseline]
    git rm -rq --cached .secruna
    rm -rf .secruna
    mkdir -p .secruna/rules
    printf 'rule\n' > .secruna/rules/r.yaml
    "$1"
    git add .secruna
    git -c core.hooksPath=/dev/null commit -qm nonregular
    refused "$(git rev-parse HEAD)" "$work/nonregular-$1" "${@:2}"
    grep -q 'not a regular file' "$work/error"
    [[ ! -e $work/nonregular-$1/.secruna-pr-base ]]
}
config_link() { printf 'x\n' > .secruna/real.yaml; ln -s real.yaml .secruna/scan.yaml; }
config_dir() { mkdir .secruna/scan.yaml; printf 'x\n' > .secruna/scan.yaml/x; }
baseline_link() { printf 'x\n' > .secruna/scan.yaml; ln -s scan.yaml .secruna/baseline.json; }
baseline_dir() { printf 'x\n' > .secruna/scan.yaml; mkdir .secruna/baseline.json; printf '{}\n' > .secruna/baseline.json/x; }
nonregular config_link
nonregular config_dir
nonregular baseline_link .secruna/baseline.json
nonregular baseline_dir .secruna/baseline.json
echo 'ok: symlinked or directory configuration and baseline at the base refused'

# Rule inventory bounds match the scan's reader: 200 rule files, 64 KiB each, at most 32 slashes in a path.
commit_rules() { git add -A .secruna && git -c core.hooksPath=/dev/null commit -qm "$1" && git rev-parse HEAD; }
git rm -rq --cached .secruna
rm -rf .secruna
mkdir -p .secruna/rules
for i in $(seq 200); do printf 'rule %s\n' "$i" > ".secruna/rules/r$i.yaml"; done
"$helper" "$(commit_rules rules200)" "$work/rules200"
jq -e '.files | length == 201' "$work/rules200/.secruna-pr-base" >/dev/null
printf 'rule 201\n' > .secruna/rules/r201.yaml
refused "$(commit_rules rules201)" "$work/rules201"
rm .secruna/rules/r201.yaml
head -c 65537 /dev/zero | tr '\0' a > .secruna/rules/r1.yaml
refused "$(commit_rules oversized)" "$work/oversized"
printf 'rule 1\n' > .secruna/rules/r1.yaml
rm .secruna/rules/r200.yaml
deep=.secruna/rules$(printf '/d%.0s' $(seq 31))/r.yaml
mkdir -p "$(dirname -- "$deep")" && printf 'rule\n' > "$deep"
refused "$(commit_rules deep)" "$work/deep"
for name in rules201 oversized deep; do [[ ! -e $work/$name/.secruna-pr-base ]]; done
no_sentinel
echo 'ok: rule count, rule size and path depth bounds refused'

# Names follow the scan's reader: valid UTF-8 without control, format, line or paragraph separator characters. The
# trees are built in the index, because some file systems refuse such names.
commit_name() { # commit_name MODE PATH: print a commit holding one blob at PATH
    local tree
    rm -f "$work/index"
    tree=$(export GIT_INDEX_FILE="$work/index" && git update-index --add --cacheinfo "$1,$blob,$2" && git write-tree)
    git commit-tree -m name "$tree"
}
blob=$(printf 'rule\n' | git hash-object -w --stdin)
number=0
for bad in $'\xff' $'\xc0\xaf' $'\xe2\x82' $'\xed\xa0\x80' $'\xf4\x90\x80\x80' $'\x01' $'\x7f' $'\n' $'\xc2\x85' \
    $'\xc2\xad' $'\xd8\x9c' $'\xe2\x80\x8b' $'\xe2\x80\xa8' $'\xe2\x80\xae' $'\xe2\x81\xa6' $'\xef\xbb\xbf' $'\xf3\xa0\x81\x81'; do
    number=$((number + 1))
    refused "$(commit_name 100644 ".secruna/rules/a${bad}b.yaml")" "$work/bad-$number"
    [[ ! -e $work/bad-$number/.secruna-pr-base ]]
    refused "$base" "$work/bad-baseline" ".secruna/a${bad}b.json"
    [[ ! -e $work/bad-baseline ]]
done
refused "$base" "$work/bad-baseline" $'.secruna/baseline.json\n'
[[ ! -e $work/bad-baseline ]]
for good in 'règle.yaml' '規則.yaml' '🔒.yaml' $'\xc2\xa0.yaml'; do
    rm -rf "$work/good"
    "$helper" "$(commit_name 100755 ".secruna/rules/$good")" "$work/good" ".secruna/$good"
    jq -e --arg path "$good" '.baseline == ".secruna/" + $path and
        any(.files[]; .path == ".secruna/rules/" + $path and .present)' "$work/good/.secruna-pr-base" >/dev/null
    [[ $(cat "$work/good/.secruna/rules/$good") == rule && ! -x $work/good/.secruna/rules/$good ]]
    git init -q --template= "$work/head"
    "$secruna" scan --pr-base-dir "$work/good" --fail-on none "$work/head" >"$work/good.log" 2>&1 ||
        { echo "FAIL: the scan refuses the base copy of $good"; exit 1; }
done
echo 'ok: unsafe or invalid UTF-8 names refused; non-ASCII names and executable rules extracted and read by the scan'

# Size bounds of the configuration and the baseline: the limit is extracted, one byte more is refused.
for item in scan.yaml:262144 baseline.json:4194304; do
    name=.secruna/${item%:*} size=${item#*:}
    for extra in 0 1; do
        blob=$(head -c "$((size + extra))" /dev/zero | tr '\0' a | git hash-object -w --stdin)
        commit=$(commit_name 100644 "$name")
        rm -rf "$work/size"
        if [[ $extra == 0 ]]; then
            "$helper" "$commit" "$work/size" .secruna/baseline.json
        else
            refused "$commit" "$work/size" .secruna/baseline.json
            [[ ! -e $work/size/.secruna-pr-base ]]
        fi
    done
done
echo 'ok: configuration and baseline size bounds'

# Uppercase ids name the same commit; the manifest holds the lowercase id.
"$helper" "$(printf '%s' "$base" | tr a-f A-F)" "$work/uppercase"
jq -e --arg base "$base" '.base == $base' "$work/uppercase/.secruna-pr-base" >/dev/null
echo 'ok: uppercase base id accepted and recorded in lowercase'

# Write failures exit 2 without a manifest, whichever command fails.
mkdir "$work/fault"
for tool in mv sed mktemp; do
    printf '#!/bin/sh\nexit 1\n' > "$work/fault/$tool"
    chmod +x "$work/fault/$tool"
    PATH="$work/fault:$PATH" refused "$base" "$work/fault-$tool"
    [[ ! -e $work/fault-$tool/.secruna-pr-base ]]
    rm "$work/fault/$tool"
done
if [[ $(id -u) != 0 ]]; then
    mkdir -m 0555 "$work/readonly"
    refused "$base" "$work/readonly/base"
    grep -q 'cannot create a new base directory' "$work/error"
else
    echo 'NOT ASSESSED: unwritable parent directory (running as root)'
fi
refused "$base" "$work/missing-parent/base"
echo 'ok: write and permission failures exit 2 without a manifest'

# The fetch runs under the time limit where timeout works, and directly where it is missing or another program.
# shellcheck disable=SC2016 # the stub's parameters expand when the stub runs, not here
printf '#!/bin/sh\n[ "$2" != true ] || exit 0\nprintf "%%s\\n" "$1" "$2" "$3" > "%s"\nexit 124\n' "$work/timeout" > "$work/fault/timeout"
chmod +x "$work/fault/timeout"
rm -f "$FETCH_DONE" "$FETCH_LOG"
FETCH_MODE=success PATH="$work/fault:$PATH" refused "$base" "$work/timed-out"
[[ $(cat "$work/timeout") == $'300\ngit\nfetch' && ! -e $FETCH_LOG && ! -e $work/timed-out ]]
printf '#!/bin/sh\nexit 1\n' > "$work/fault/timeout"
FETCH_MODE=success PATH="$work/fault:$PATH" "$helper" "$base" "$work/no-timeout"
cmp "$work/expected-fetch" "$FETCH_LOG"
rm -r "$work/fault"
echo 'ok: fetch bounded by timeout; a timed-out fetch is refused'

# Real Git without the stub: a shallow clone lacks the base, and the helper fetches it over the file transport.
(
    export PATH="${PATH#"$work/bin:"}"
    git init -q --template= "$work/origin"
    cd "$work/origin"
    mkdir .secruna
    printf 'schema: secruna.scan-config/v1\n' > .secruna/scan.yaml
    git add .secruna
    git -c core.hooksPath=/dev/null commit -qm base
    origin_base=$(git rev-parse HEAD)
    git -c core.hooksPath=/dev/null commit -q --allow-empty -m head
    git clone -q --template= --depth 1 "file://$work/origin" "$work/clone"
    cd "$work/clone"
    if git cat-file -e "$origin_base^{commit}" 2>/dev/null; then echo 'FAIL: the clone holds the base'; exit 1; fi
    "$helper" "$origin_base" "$work/real-fetch"
    cmp "$work/origin/.secruna/scan.yaml" "$work/real-fetch/.secruna/scan.yaml"
    refused 0123456789abcdef0123456789abcdef01234567 "$work/real-missing"
    [[ ! -e $work/real-missing ]]
    git init -q --template= --object-format=sha256 "$work/sha256"
    cd "$work/sha256"
    cp -R "$work/origin/.secruna" .
    git add .secruna
    git -c core.hooksPath=/dev/null commit -qm base
    sha256=$(git rev-parse HEAD)
    [[ ${#sha256} == 64 ]]
    "$helper" "$sha256" "$work/sha256-base"
    jq -e --arg base "$sha256" '.base == $base and (.files | length == 1 and .[0].present)' "$work/sha256-base/.secruna-pr-base" >/dev/null
    "$secruna" scan --pr-base-dir "$work/sha256-base" "$work/sha256" >/dev/null 2>&1
)
echo 'ok: real fetch of a missing base from a shallow clone; SHA-256 repository'

# The same extraction and refusals under every POSIX shell found here.
blob=$(printf 'rule\n' | git hash-object -w --stdin)
hostile=$(commit_name 100644 ".secruna/rules/\$(touch pwned) \"é\".yaml")
unsafe=$(commit_name 100644 $'.secruna/rules/\xe2\x80\xae.yaml')
"$helper" "$hostile" "$work/shell-reference" .secruna//b.json
for shell in dash 'bash --posix' 'busybox sh' ksh mksh yash; do
    command -v "${shell%% *}" >/dev/null || { echo "NOT ASSESSED: helper under $shell (not installed)"; continue; }
    label=${shell// /-}
    read -ra run <<<"$shell"
    "${run[@]}" "$helper" "$hostile" "$work/shell-$label" .secruna//b.json
    diff -r "$work/shell-reference" "$work/shell-$label"
    status=0
    "${run[@]}" "$helper" "$unsafe" "$work/shell-unsafe-$label" >/dev/null 2>&1 || status=$?
    [[ $status == 2 && ! -e $work/shell-unsafe-$label/.secruna-pr-base ]]
    echo "ok: helper under $shell"
done
no_sentinel

cmp "$helper" "$root/integrations/scan-action/secruna-pr-base"
# Mode bits, not access(2): an access check can report "executable" for a 0644 file under some sandboxes.
for copy in "$helper" "$root/integrations/scan-action/secruna-pr-base"; do
    [[ -n $(find "$copy" -prune -type f -perm -755) ]] || { echo "FAIL: $copy is not mode 0755"; exit 1; }
done
if git -C "$root" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    modes=$(git -C "$root" ls-files -s -- integrations/ci/secruna-pr-base integrations/scan-action/secruna-pr-base |
        cut -c1-6 | tr '\n' ' ')
    [[ $modes == '100755 100755 ' ]]
fi
echo 'ok: action helper byte-identical and executable'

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
