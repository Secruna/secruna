#!/usr/bin/env bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
#
# Tests of scan.sh and action.yml (scan-engine §10.1, FR-1.15). Usage: scan_test.sh SECRUNA_BINARY; for a
# mirrored tree with SCAN_TEST_TREE=mirrored SCAN_TEST_UPLOAD_COMMIT=<reviewed commit of upload-sarif>.
# The binary scans testdata/fixtures/scan-action and the action directory; a stub `secruna` serves the
# injection, truncation and count cases. No network. Exit 0 passed, 1 a case failed, 2 cannot run.
set -euo pipefail

here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
action=$(dirname -- "$here")
repo=$(CDPATH='' cd -- "$action/../.." && pwd)
real=${1:-}
[[ -n $real && -x $real ]] || {
	printf 'scan_test: usage: scan_test.sh SECRUNA_BINARY\n' >&2
	exit 2
}
real=$(CDPATH='' cd -- "$(dirname -- "$real")" && pwd)/$(basename -- "$real")
# SCAN_TEST_TREE: source (default) expects upload-sarif at the tag v4; mirrored, at exactly
# the commit SCAN_TEST_UPLOAD_COMMIT.
case ${SCAN_TEST_TREE:-source} in
source) upload_ref='v4' ;;
mirrored)
	upload_ref=${SCAN_TEST_UPLOAD_COMMIT:-}
	[[ $upload_ref =~ ^[0-9a-f]{40}$ ]] || {
		printf 'scan_test: SCAN_TEST_UPLOAD_COMMIT must be the full commit that the mirrored tree pins\n' >&2
		exit 2
	}
	;;
*)
	printf 'scan_test: SCAN_TEST_TREE must be source or mirrored\n' >&2
	exit 2
	;;
esac

work=$(mktemp -d "${TMPDIR:-/tmp}/secruna-scan-test.XXXXXX")
trap 'rm -rf "$work"' EXIT

# The real binary as `secruna`, and a stub, each alone in a directory for PATH.
mkdir -p "$work/real" "$work/stub"
exe=secruna
[[ $real == *.exe ]] && exe=secruna.exe
cp "$real" "$work/real/$exe"
cat >"$work/stub/secruna" <<'STUB'
#!/usr/bin/env bash
# Stub: records each argument on its own line; mode from STUB_MODE.
printf '%s\n' "$@" >"$STUB_ARGS"
md= json=
while [[ $# -gt 0 ]]; do
	case $1 in --output) case $2 in md=*) md=${2#md=} ;; json=*) json=${2#json=} ;; esac ;; esac
	shift
done
[[ -z ${STUB_JSON+x} ]] && STUB_JSON='{"summary": {"fail_on_count": 0, "total": 0}}'
[[ -z $STUB_JSON ]] || printf '%s\n' "$STUB_JSON" >"$json"
case ${STUB_MODE:-} in
big) # 2 MiB of 100-byte lines, the last without a newline.
	awk 'BEGIN { for (i = 0; i < 20971; i++) printf "| line %06d | %83s |\n", i, "x"; printf "tail" }' >"$md"
	exit 1 ;;
utf8) # 1.2 MB of three-byte characters after STUB_PAD ASCII bytes, so that the cut falls inside one.
	awk -v pad="${STUB_PAD:-}" 'BEGIN { for (i = 0; i < 33; i++) t = t "\342\202\254"
		for (i = 0; i < 12000; i++) printf "|%s%s\n", (i ? "" : pad), t }' >"$md"
	exit 1 ;;
fail3) exit 3 ;;
*) printf '# Secruna Scan\n\nstub report\n' >"$md"; exit 0 ;;
esac
STUB
chmod 0755 "$work/stub/secruna"

for name in high clean; do
	mkdir -p "$work/fixtures/$name"
	cp -R "$repo/testdata/fixtures/scan-action/$name/." "$work/fixtures/$name/"
	git init -q "$work/fixtures/$name" # secruna scans git work trees; the files stay untracked
done

failed=0
check() { # check DESCRIPTION CONDITION...
	local what=$1
	shift
	if "$@"; then
		printf 'ok    %s\n' "$what"
	else
		printf 'FAIL  %s\n' "$what"
		failed=1
	fi
}

# run_scan NAME BIN_DIR [VAR=VALUE...]: runs scan.sh as the action's Scan step does, in a clean
# environment with the action's defaults; later VAR=VALUE arguments replace them. Sets status,
# temp, output (GITHUB_OUTPUT), summary (GITHUB_STEP_SUMMARY), log and args (stub arguments).
# The summary file holds the text $before when the step starts.
before=
run_scan() {
	local name=$1 bin=$2
	shift 2
	temp="$work/$name/temp"
	output="$work/$name/output"
	summary="$work/$name/summary"
	log="$work/$name/log"
	args="$work/$name/args"
	mkdir -p "$temp"
	: >"$output"
	printf '%s' "$before" >"$summary"
	set +e
	(cd "$work/$name" && env -i PATH="$bin:$PATH" HOME="$work/$name" LC_ALL=C \
		RUNNER_TEMP="$temp" GITHUB_OUTPUT="$output" GITHUB_STEP_SUMMARY="$summary" STUB_ARGS="$args" \
		INPUT_PATH=. INPUT_FAIL_ON=high INPUT_FORMAT=sarif INPUT_BASELINE= INPUT_ARGS= \
		INPUT_CATEGORY=secruna-scan "$@" bash "$action/scan.sh" >"$log" 2>&1)
	status=$?
	set -e
}

out() { sed -n "s/^$1=//p" "$output"; }
has_out() { [[ $(out "$1") == "$2" ]]; }

# A copy of the action whose install.sh is a stub: it records SECRUNA_VERSION and puts SECRUNA_BIN
# on GITHUB_PATH (install.sh itself is tested by install_test.sh). action.yml and scan.sh are the
# real files unless a case replaces them.
copy_action() { # copy_action DIR [ACTION_YML]
	mkdir -p "$1"
	cp "${2:-$action/action.yml}" "$1/action.yml"
	cp "$action/scan.sh" "$1/scan.sh"
	printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$SECRUNA_VERSION" >"$INSTALL_LOG"\nprintf "%%s\\n" "$SECRUNA_BIN" >>"$GITHUB_PATH"\n' >"$1/install.sh"
	chmod 0755 "$1/install.sh" "$1/scan.sh"
}
copy_action "$work/action"

# run_action NAME BIN_DIR [ACTION_DIR] -- [INPUT=VALUE...]: runs every step of action.yml with
# test/run_action.sh, as a runner runs `uses: ./integrations/scan-action` with these inputs. Sets
# rstatus, temp, summary, aout (action outputs), steps, uses, args (stub arguments), installed.
run_action() {
	local name=$1 bin=$2 dir="$work/action"
	shift 2
	[[ $1 == -- ]] || { dir=$1 && shift; }
	shift
	temp="$work/$name/temp" summary="$work/$name/summary" args="$work/$name/args"
	installed="$work/$name/installed" aout="$work/$name/run/outputs" steps="$work/$name/run/steps"
	uses="$work/$name/run/uses"
	mkdir -p "$temp" && : >"$summary"
	set +e
	(cd "$work" && env -i PATH="$PATH" HOME="$work" LC_ALL=C RUNNER_TEMP="$temp" \
		GITHUB_STEP_SUMMARY="$summary" STUB_ARGS="$args" INSTALL_LOG="$installed" SECRUNA_BIN="$bin" \
		${STUB_MODE:+"STUB_MODE=$STUB_MODE"} bash "$here/run_action.sh" "$dir" "$work/$name/run" "$@" \
		>"$work/$name/log" 2>&1)
	rstatus=$?
	set -e
}
aout() { sed -n "s/^$1=//p" "$aout"; }
step() { sed -n "s/^$1"$'\t'"//p" "$steps"; } # step NAME: its exit code, "skipped" or "not run (uses)"

# 1. A fixture with a high finding: the step succeeds, the outputs carry exit code 1, the summary
# holds the report and every selected file exists (the action's last step: section 10).
run_scan high "$work/real" INPUT_PATH="$work/fixtures/high" INPUT_FORMAT=sarif,json INPUT_CATEGORY=acme-category
check "high: scan step exits 0" [ "$status" -eq 0 ]
check "high: exit-code output is 1" has_out exit-code 1
check "high: findings output is at least 1" [ "$(out findings)" -ge 1 ]
check "high: fail-on-count output is at least 1" [ "$(out fail-on-count)" -ge 1 ]
check "high: sarif-file exists" [ -s "$(out sarif-file)" ]
check "high: json-file exists" [ -s "$(out json-file)" ]
check "high: markdown-file exists" [ -s "$(out markdown-file)" ]
check "high: outputs under RUNNER_TEMP/secruna" has_out sarif-file "$temp/secruna/scan.sarif"
check "high: the summary holds the report" grep -q SCN-601 "$summary" && check "high: the summary is the Markdown report" cmp -s "$summary" "$(out markdown-file)"
check "high: the log shows the table" grep -q 'SCN-601' "$log"
# Not the default category, which secruna would also write without --sarif-category.
check "high: SARIF uses the category" grep -qF '"id": "acme-category/' "$(out sarif-file)"

# 2. A clean fixture: exit code 0, no findings, no JSON file when json is not selected.
run_scan clean "$work/real" INPUT_PATH="$work/fixtures/clean" INPUT_FORMAT=md
check "clean: scan step exits 0" [ "$status" -eq 0 ]
check "clean: exit-code output is 0" has_out exit-code 0
check "clean: findings output is 0" has_out findings 0
check "clean: no sarif-file" has_out sarif-file ""
check "clean: no json-file" has_out json-file ""

# 2a. Blanks around the commas of format do not change it; an empty entry or a tab is refused.
n=0
for format in 'sarif, json' ' sarif ,json , md '; do
	n=$((n + 1))
	run_scan "format-$n" "$work/real" INPUT_PATH="$work/fixtures/clean" INPUT_FORMAT="$format"
	check "format '$format': exit-code output is 0" has_out exit-code 0
	check "format '$format': sarif-file exists" [ -s "$(out sarif-file)" ]
	check "format '$format': json-file exists" [ -s "$(out json-file)" ]
done
for format in 'sarif,,json' ', sarif' $'sarif,\tjson'; do
	n=$((n + 1))
	run_scan "format-$n" "$work/stub" INPUT_FORMAT="$format"
	check "format '$format': exit-code output is 2" has_out exit-code 2
	check "format '$format': secruna did not run" [ ! -e "$args" ]
done

# 2b. Several paths with the real binary: relative ones resolve in the working directory, the findings
# of all of them count, and one that does not exist never passes.
mkdir -p "$work/paths"
cp -R "$work/fixtures/high" "$work/paths/high"
cp -R "$work/fixtures/high" "$work/paths/second"
cp -R "$work/fixtures/clean" "$work/paths/clean"
run_scan paths "$work/real" INPUT_PATH=clean
check "path clean: exit-code output is 0" has_out exit-code 0
run_scan paths "$work/real" INPUT_PATH='clean high'
check "paths clean and high: exit-code output is 1" has_out exit-code 1
one=$(out findings)
run_scan paths "$work/real" INPUT_PATH=$' high\tclean\nsecond '
check "paths high, clean and second: exit-code output is 1" has_out exit-code 1
check "paths high, clean and second: the findings of both count" [ "${one:-0}" -ge 1 -a "$(out findings)" = "$((2 * ${one:-0}))" ]
run_scan paths "$work/real" INPUT_PATH='clean absent'
check "paths clean and absent: exit-code output is 2" has_out exit-code 2

# 2c. The input baseline with the real binary, outside a pull request: known findings do not count, new
# ones do, and a baseline that cannot be read never passes.
known='known findings.json'
check "baseline: written" sh -c 'cd "$1" && "$2" scan --fail-on none --write-baseline "$3" -- high >/dev/null 2>&1' \
	sh "$work/paths" "$real" "$known"
run_scan paths "$work/real" INPUT_PATH=high INPUT_BASELINE="$known"
check "baseline: exit-code output is 0" has_out exit-code 0
check "baseline: findings output is 0" has_out findings 0
cp "$work/paths/high/.github/workflows/audit.yml" "$work/paths/high/.github/workflows/new.yml"
run_scan paths "$work/real" INPUT_PATH=high INPUT_BASELINE="$known"
check "baseline, a new workflow: exit-code output is 1" has_out exit-code 1
check "baseline, a new workflow: only its findings count" has_out findings "$one"
printf '{' >"$work/paths/broken.json"
for file in absent.json broken.json; do
	run_scan paths "$work/real" INPUT_PATH=clean INPUT_BASELINE="$file"
	check "baseline $file: exit-code output is 2" has_out exit-code 2
	check "baseline $file: no count is reported" has_out findings ""
done

# 3. (The final step without an exit code: section 10.)

# 4. Injection through path, args, baseline and sarif-category has no effect: no command runs and
# each value reaches secruna as data.
[[ ! -e /tmp/pwned ]] || {
	printf 'scan_test: /tmp/pwned exists before the test; remove it\n' >&2
	exit 2
}
n=0
for input in INPUT_PATH INPUT_ARGS INPUT_BASELINE INPUT_CATEGORY; do
	for payload in '$(touch /tmp/pwned)' "\$(touch $work/pwned)" "\`touch $work/pwned\`" \
		"x; touch $work/pwned" "x && touch $work/pwned" $'x\ntouch '"$work/pwned" "\${IFS}*"; do
		n=$((n + 1))
		run_scan "inject-$n" "$work/stub" "$input=$payload"
		check "injection $n ($input): no command ran" sh -c '[ ! -e "$1" ] && [ ! -e /tmp/pwned ]' sh "$work/pwned"
		check "injection $n ($input): the step completes" [ "$status" -eq 0 ]
	done
done
run_scan inject-args "$work/stub" INPUT_ARGS='$(touch /tmp/pwned)'
check "args: passed as a literal argument" grep -qxF '$(touch' "$args"
run_scan inject-path "$work/stub" INPUT_PATH='--output=json=/x $(id)'
check "path: after --, so never read as a flag" sh -c 'sed -n "/^--\$/,\$p" "$1" | grep -qxF -- "--output=json=/x"' sh "$args"
run_scan inject-baseline "$work/stub" INPUT_BASELINE='a b $(id)'
check "baseline: one argument" grep -qxF 'a b $(id)' "$args"
run_scan inject-category "$work/stub" INPUT_CATEGORY='c $(id)'
check "sarif-category: one argument" grep -qxF 'c $(id)' "$args"

# path and args are split at blanks, tabs and newlines only: quotes stay in the words and a pattern is
# not expanded, although the working directory holds files that match it.
words=$'one\ttwo\n"three  four"\\ *'
run_scan split-args "$work/stub" INPUT_ARGS="$words"
check "args: split at blanks, quotes and patterns kept" \
	[ "$(sed '/^--$/,$d' "$args" | tail -n 5)" = $'one\ntwo\n"three\nfour"\\\n*' ]
run_scan split-path "$work/stub" INPUT_PATH="$words"
check "path: split at blanks, quotes and patterns kept" \
	[ "$(sed '1,/^--$/d' "$args")" = $'one\ntwo\n"three\nfour"\\\n*' ]

# 5. A 2 MiB report is cut at a line boundary below 1,000,000 bytes and ends with the pointer.
run_scan big "$work/stub" STUB_MODE=big
md=$(out markdown-file)
size=$(wc -c <"$summary" | tr -d ' ')
check "truncation: the report is 2 MiB" [ "$(wc -c <"$md" | tr -d ' ')" -ge 2097152 ]
check "truncation: the summary is below 1,000,000 bytes" [ "$size" -lt 1000000 ]
check "truncation: the summary is more than 990,000 bytes" [ "$size" -gt 990000 ]
check "truncation: the last line points to the full report" sh -c 'tail -n 1 "$1" | grep -qF "$2"' sh "$summary" "$md"
# whole_lines SUMMARY REPORT: without its two last lines, SUMMARY is a prefix of REPORT (whose lines begin
# with "|") that ends at a line boundary.
whole_lines() {
	local n
	LC_ALL=C sed '$d' "$1" | LC_ALL=C sed '$d' >"$1.body"
	n=$(wc -c <"$1.body" | tr -d ' ')
	[[ $n -gt 0 ]] && head -c "$n" "$2" | cmp -s - "$1.body" && [[ $(head -c "$((n + 1))" "$2" | tail -c 1) == '|' ]]
}
check "truncation: the rest is a prefix of the report ending at a line boundary" whole_lines "$summary" "$md"
check "truncation: exit-code output is 1" has_out exit-code 1
# Three offsets of a three-byte character: at least two of them put the byte limit inside a character.
for pad in '' x xx; do
	run_scan "utf8-${#pad}" "$work/stub" STUB_MODE=utf8 STUB_PAD="$pad"
	size=$(wc -c <"$summary" | tr -d ' ')
	check "truncation, multibyte, offset ${#pad}: between 990,000 and 1,000,000 bytes" [ "$size" -gt 990000 -a "$size" -lt 1000000 ]
	check "truncation, multibyte, offset ${#pad}: whole lines, so whole characters" whole_lines "$summary" "$(out markdown-file)"
done

# 5a. A summary file that already holds content: the content stays, the report starts on its own line, and
# both together stay below the limit.
report=$'# Secruna Scan\n\nstub report'
for before in $'## Before\n' '## Before'; do
	run_scan "before-${#before}" "$work/stub"
	check "summary with ${#before} bytes: kept, and the report follows on its own line" \
		[ "$(cat "$summary")" = $'## Before\n'"$report" ]
done
before='## Before'
run_scan before-fail3 "$work/stub" STUB_MODE=fail3
check "summary with content, no report: the message is on its own line" \
	sh -c '[ "$(head -n 1 "$1")" = "## Before" ] && sed -n 2p "$1" | grep -q "no report"' sh "$summary"
kept() { printf '%s\n' "$before" | cmp -s - <(head -n "$1" "$summary"); } # kept LINES: $before is still there
before=$(awk 'BEGIN { for (i = 0; i < 3000; i++) printf "%099d\n", i }')
run_scan before-big "$work/stub" STUB_MODE=big
size=$(wc -c <"$summary" | tr -d ' ')
check "summary with 300,000 bytes: between 990,000 and 1,000,000 bytes" [ "$size" -gt 990000 -a "$size" -lt 1000000 ]
check "summary with 300,000 bytes: the content is kept" kept 3000
tail -n +3001 "$summary" >"$work/before-big/rest"
check "summary with 300,000 bytes: whole lines of the report follow" whole_lines "$work/before-big/rest" "$(out markdown-file)"
check "summary with 300,000 bytes: the last line is the pointer" sh -c 'tail -n 1 "$1" | grep -qF "$2"' sh "$summary" "$(out markdown-file)"
# No room for one line of the report: the pointer alone follows.
before=$(awk 'BEGIN { for (i = 0; i < 9999; i++) printf "%099d\n", i }')
run_scan before-full "$work/stub" STUB_MODE=big
check "full summary: the scan step exits 0" [ "$status" -eq 0 ]
check "full summary: the content is kept" kept 9999
check "full summary: only the pointer follows" sh -c \
	'[ "$(tail -n +10000 "$1" | grep -c .)" -eq 1 ] && tail -n 1 "$1" | grep -qF "$2"' sh "$summary" "$(out markdown-file)"
before=

# 6. No report (internal error): exit-code 3, the summary says so.
run_scan fail3 "$work/stub" STUB_MODE=fail3
check "no report: exit-code output is 3" has_out exit-code 3
check "no report: the summary says no report" grep -q 'no report' "$summary"

# 6a. The counts are read from the JSON structure, not from its layout; a result without exactly one readable
# pair never passes: exit code 0 becomes 3, and the log says why.
decoy='"note": "\"summary\": {\"total\": 9, \"fail_on_count\": 9}", "units": [{"summary": {"total": 8, "fail_on_count": 8}}]'
good='"summary": {"by_severity": {"total": 7}, "fail_on_count": 2, "top_rules": [{"total": 6}], "total": 41}'
for layout in compact tabs; do
	text="{$decoy, $good, \"z\": 1}"
	[[ $layout == compact ]] || text=$(printf '{\n\t%s,\n\t"summary"\n:\n{\n\t\t"total"\t:\t41,\n\t\t"fail_on_count":2\n}\n}' "$decoy")
	run_scan "counts-$layout" "$work/stub" STUB_JSON="$text"
	check "counts, $layout layout: findings output" has_out findings 41
	check "counts, $layout layout: fail-on-count output" has_out fail-on-count 2
	check "counts, $layout layout: exit-code output is 0" has_out exit-code 0
done
n=0
for text in '' '{' "{$decoy}" "{$good" "{$good, $good}" '{"summary": {"total": 0}}' '{"summary": {"total": "0", "fail_on_count": 0}}' \
	'{"summary": {"total": -1, "fail_on_count": 0}}' '[{"summary": {"total": 0, "fail_on_count": 0}}]'; do
	n=$((n + 1))
	run_scan "badcounts-$n" "$work/stub" STUB_JSON="$text"
	check "unreadable counts $n: the scan step completes" [ "$status" -eq 0 ]
	check "unreadable counts $n: exit-code output is 3" has_out exit-code 3
	check "unreadable counts $n: no count is reported" sh -c '! grep -qE "^(findings|fail-on-count)=." "$1"' sh "$output"
	check "unreadable counts $n: the log says why" grep -q 'JSON result' "$log"
done
run_scan badcounts-code1 "$work/stub" STUB_JSON= STUB_MODE=big
check "unreadable counts, exit code 1: kept" has_out exit-code 1

# 7. An unknown format is refused before secruna runs (the action then fails: section 10).
run_scan badformat "$work/stub" INPUT_FORMAT=sarif,html
check "bad format: refused" [ "$status" -ne 0 ]
check "bad format: secruna did not run" [ ! -e "$args" ]
check "bad format: exit-code output is 2" has_out exit-code 2
# So is upload-sarif without a SARIF file to upload, and a value that is neither true nor false.
for case in 'true json' 'true md' 'true ' 'yes sarif'; do
	run_scan "badupload-${case// /-}" "$work/stub" INPUT_UPLOAD_SARIF="${case%% *}" INPUT_FORMAT="${case#* }"
	check "upload-sarif, format '$case': refused" [ "$status" -eq 2 ]
	check "upload-sarif, format '$case': secruna did not run" [ ! -e "$args" ]
	check "upload-sarif, format '$case': exit-code output is 2" has_out exit-code 2
	check "upload-sarif, format '$case': the log names the input" grep -q 'upload-sarif' "$log"
done

# 8. action.yml: every input reaches run: only through env, the final step is as tested here, and
# every uses: is a full commit (upload-sarif only: the tag v4 in the source tree, the reviewed commit in the mirrored tree).
yml="$action/action.yml"
# run_expressions FILE: each line of a run: value that holds an expression, whether on the run: line
# or on a continuation line (block scalar or multi-line plain scalar, indented beyond the key).
run_expressions() {
	LC_ALL=C awk '
		{ match($0, /^ */); ind = RLENGTH; text = $0; sub(/^ *(- )?/, "", text) }
		inrun && $0 ~ /^ *$/ { next }
		inrun && ind > key { if (index($0, "${{")) print NR ": " $0; next }
		{ inrun = 0 }
		text ~ /^run:/ { inrun = 1; key = ind + ($0 ~ /^ *- / ? 2 : 0); if (index(text, "${{")) print NR ": " $0 }
	' "$1"
}
no_run_expressions() { [[ -f $1 && -z $(run_expressions "$1") ]]; }
check "action.yml: no expression in a run: value" no_run_expressions "$yml"
# unpinned_uses FILE: each uses: line whose reference is not a full commit or, for upload-sarif, not the expected one.
unpinned_uses() {
	local lines upload='github/codeql-action/upload-sarif'
	lines=$(grep -nE '^ *(- *)?["'\'']?uses["'\'']? *:' "$1") || return 0
	grep -F "$upload" <<<"$lines" | grep -vE "uses: $upload@$upload_ref( +#.*)?\$" || true
	grep -vF "$upload" <<<"$lines" | grep -vE 'uses: [A-Za-z0-9_./-]+@[0-9a-f]{40}( +#.*)?$' || true
}
all_uses_pinned() { grep -q 'uses:' "$1" && [[ -z $(unpinned_uses "$1") ]]; }
check "action.yml: every uses: is pinned" all_uses_pinned "$yml"
check "action.yml: the final step" grep -qF 'run: "exit \"${EXIT_CODE:-3}\""' "$yml"
check "action.yml: upload only when upload-sarif is true" grep -qF "inputs.upload-sarif == 'true'" "$yml"
check "action.yml: the ten inputs including upload" sh -c '[ "$(sed -n "/^inputs:/,/^outputs:/p" "$1" | grep -cE "^  [a-z-]+:")" -eq 10 ]' sh "$yml"
# The README is the listing text: it names the action tag v0.X.Y that installs the default 0.X.Y.
readme="$action/README.md"
default=$(sed -n '/^  version:/,/^  [a-z-]*:$/s/^    default: "\(.*\)"$/\1/p' "$yml")
check "action.yml: the default version is a 0.X.Y release" grep -qxE '0\.[0-9]+\.[0-9]+' <<<"$default"
check "README: the example pins the action tag of the default version" \
	grep -qF "uses: secruna/scan-action@<full commit SHA> # v$default" "$readme"
check "README: the version input documents the default" grep -qF "| \`version\` | \`$default\` |" "$readme"
# Every input and output of action.yml is documented: an input row holds its default, or the word empty.
undocumented() { # undocumented ACTION_YML README: the inputs and outputs without their table row
	local name text
	while IFS=$'\t' read -r name text; do
		if [[ -n $text ]]; then text="\`$text\`"; else text=empty; fi
		grep -qF "| \`$name\` | $text |" "$2" || printf 'input %s\n' "$name"
	done < <(sed -n '/^inputs:/,/^outputs:/p' "$1" | awk '
		/^  [a-z-]+:$/ { name = $1; sub(/:$/, "", name) }
		/^    default:/ { sub(/^    default: "/, ""); sub(/"$/, ""); print name "\t" $0 }')
	while IFS= read -r name; do
		grep -qE "^\| (\`[a-z-]+\`, )*\`$name\`(, \`[a-z-]+\`)* \|" "$2" || printf 'output %s\n' "$name"
	done < <(sed -n '/^outputs:/,/^runs:/p' "$1" | sed -n 's/^  \([a-z-]*\):$/\1/p')
}
check "README: every input with its default and every output" [ -z "$(undocumented "$yml" "$readme")" ]
grep -vE '^\| `(baseline|exit-code)` ' "$readme" >"$work/readme-cut.md"
check "control: a missing input row and a missing output row are found" \
	[ "$(undocumented "$yml" "$work/readme-cut.md" | grep -cxE 'input baseline|output exit-code')" -eq 2 ]
check "README: the permission of the input upload" grep -qE '^\| `id-token: write` \| .*`upload: true`' "$readme"
check "README: the status says released" grep -qE '^\| Status \| Released ' "$readme"
check "README: no pre-release status" sh -c '! grep -qiE "pre-release|no .?secruna.? release exists" "$1"' sh "$readme"

# 9. Self-scan of the action directory: nothing above info, no SCN-604 or SCN-606.
set +e
"$real" scan "$action" --fail-on low --min-severity info --output "json=$work/self.json" >"$work/self.log" 2>&1
self=$?
set -e
check "self-scan: exit 0 with --fail-on low" [ "$self" -eq 0 ]
check "self-scan: no SCN-604 or SCN-606" sh -c '! grep -qE "\"rule_id\": *\"SCN-60[46]\"" "$1"' sh "$work/self.json"
# Only rule_id fields count: coverage lists every rule id of its ASI category, findings or not.
# action.yml is read as the local action of a workflow, so the action is also scanned through a caller. The
# control adds one agent step to the copy: both rules must then report it, or the clean result means nothing.
caller() { # caller NAME: scans a repository whose workflow calls $work/NAME/act; the result is $work/NAME.json
	mkdir -p "$work/$1/.github/workflows"
	git init -q "$work/$1"
	printf 'on: issues\npermissions: {contents: read}\njobs:\n  scan:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: ./act\n' \
		>"$work/$1/.github/workflows/scan.yml"
	"$real" scan "$work/$1" --fail-on none --min-severity info --output "json=$work/$1.json" >"$work/$1.log" 2>&1
}
reports() { grep -qE "\"rule_id\": *\"$2\"" "$work/$1.json"; } # reports NAME RULE: RULE has a finding
silent() { [[ -s $work/$1.json ]] && ! reports "$1" "$2"; }
mkdir -p "$work/called/act" "$work/called-agent/act"
cp "$action/action.yml" "$action"/*.sh "$work/called/act/"
cp "$action"/*.sh "$work/called-agent/act/"
awk '{ print } $0 == "  steps:" { print "    - uses: openai/codex-action@v1\n      with:\n        prompt: \"Review: ${{ github.event.issue.body }}\"" }' \
	"$action/action.yml" >"$work/called-agent/act/action.yml"
check "self-scan through a workflow: scanned" caller called
check "self-scan through a workflow, control: scanned" caller called-agent
for rule in SCN-604 SCN-606; do
	check "self-scan through a workflow: no $rule" silent called "$rule"
	check "control: $rule reports an agent step added to action.yml" reports called-agent "$rule"
done
check "self-scan through a workflow: action.yml was read" sh -c '! grep -q local_action_unread "$1"' sh "$work/called.json"

# 10. The composite action: every step of action.yml through test/run_action.sh, with the install
# stub of copy_action. A high finding at the default fail-on fails the last step with exit code 1.
run_action act-high "$work/real" -- path="$work/fixtures/high"
check "action high: run_action read action.yml" [ "$rstatus" -eq 0 ]
check "action high: install got the default version" grep -qx 0.2.0 "$installed"
check "action high: the Scan step exits 0" [ "$(step Scan)" = 0 ]
check "action high: the last step exits 1" [ "$(step 'Fail on findings')" = 1 ]
check "action high: output exit-code is 1" [ "$(aout exit-code)" = 1 ]
check "action high: output findings is at least 1" [ "$(aout findings)" -ge 1 ]
check "action high: output fail-on-count is at least 1" [ "$(aout fail-on-count)" -ge 1 ]
check "action high: output sarif-file" sh -c '[ "$1" = "$2/secruna/scan.sarif" ] && [ -s "$1" ]' sh "$(aout sarif-file)" "$temp"
check "action high: output json-file is empty (json not selected)" [ -z "$(aout json-file)" ]
check "action high: output markdown-file" [ -s "$(aout markdown-file)" ]
check "action high: the job summary holds the report" grep -q SCN-601 "$summary"
check "action high: no upload when upload-sarif is false" [ "$(step 'Upload SARIF')" = skipped ]

run_action act-critical "$work/real" -- path="$work/fixtures/high" fail-on=critical format=sarif,json
check "action fail-on critical: the last step exits 0" [ "$(step 'Fail on findings')" = 0 ]
check "action fail-on critical: output exit-code is 0" [ "$(aout exit-code)" = 0 ]
check "action fail-on critical: output fail-on-count is 0" [ "$(aout fail-on-count)" = 0 ]
check "action fail-on critical: output json-file" [ -s "$(aout json-file)" ]

run_action act-clean "$work/real" -- path="$work/fixtures/clean"
check "action clean: the last step exits 0" [ "$(step 'Fail on findings')" = 0 ]
check "action clean: output findings is 0" [ "$(aout findings)" = 0 ]

run_action act-upload "$work/real" -- path="$work/fixtures/high" fail-on=critical upload-sarif=true \
	sarif-category=acme-scan version=9.9.9
check "action upload: install got the version input" grep -qx 9.9.9 "$installed"
check "action upload: the upload step would run" [ "$(step 'Upload SARIF')" = 'not run (uses)' ]
# The reference is exactly @v4 in the source tree, and the reviewed commit in the mirrored tree.
check "action upload: upload-sarif at $upload_ref" sh -c \
	'head -n 1 "$1" | grep -qxF "uses=github/codeql-action/upload-sarif@$2"' sh "$uses" "$upload_ref"
check "action upload: upload-sarif with the SARIF file and category" sh -c \
	'[ "$(tail -n +2 "$1")" = "$(printf "sarif_file=%s\ncategory=acme-scan" "$2/secruna/scan.sarif")" ]' \
	sh "$uses" "$temp"

run_action act-upload-nosarif "$work/stub" -- upload-sarif=true format=json
check "action upload without sarif: the Scan step exits 2" [ "$(step Scan)" = 2 ]
check "action upload without sarif: no upload" [ "$(step 'Upload SARIF')" = skipped ]
check "action upload without sarif: the last step exits 2" [ "$(step 'Fail on findings')" = 2 ]

# The scripts run through bash from any directory: a path with a blank, files without the executable bit.
copy_action "$work/action dir"
chmod 0644 "$work/action dir/install.sh" "$work/action dir/scan.sh"
run_action act-blank "$work/real" "$work/action dir" -- path="$work/fixtures/high"
check "action path with a blank, no executable bit: install ran" grep -qx 0.2.0 "$installed"
check "action path with a blank, no executable bit: the Scan step exits 0" [ "$(step Scan)" = 0 ]
check "action path with a blank, no executable bit: the last step exits 1" [ "$(step 'Fail on findings')" = 1 ]

copy_action "$work/action-noexit"
printf '#!/usr/bin/env bash\nexit 0\n' >"$work/action-noexit/scan.sh"
run_action act-noexit "$work/stub" "$work/action-noexit" --
check "action without exit-code output: the last step exits 3" [ "$(step 'Fail on findings')" = 3 ]

run_action act-badformat "$work/stub" -- format=sarif,html
check "action bad format: the Scan step exits 2" [ "$(step Scan)" = 2 ]
check "action bad format: the last step exits 2" [ "$(step 'Fail on findings')" = 2 ]

# Injection through the action's inputs path, args, baseline and sarif-category: no command runs.
n=0
for input in path args baseline sarif-category; do
	for payload in '$(touch /tmp/pwned)' "\$(touch $work/pwned)" "\`touch $work/pwned\`" \
		"x; touch $work/pwned" $'x\ntouch '"$work/pwned" "\"; touch $work/pwned; \""; do
		n=$((n + 1))
		run_action "act-inject-$n" "$work/stub" -- "$input=$payload"
		check "action injection $n ($input): no command ran" sh -c '[ ! -e "$1" ] && [ ! -e /tmp/pwned ]' sh "$work/pwned"
		check "action injection $n ($input): the Scan step exits 0" [ "$(step Scan)" = 0 ]
	done
done
run_action act-inject-args "$work/stub" -- args='$(touch /tmp/pwned)'
check "action args: reaches secruna as literal words" sh -c 'grep -qxF "\$(touch" "$1" && grep -qxF "/tmp/pwned)" "$1"' sh "$args"

# Controls: each mutation of action.yml must make a check of this section fail.
mutant() { # mutant NAME FROM TO: a copy of the action whose action.yml has the line text FROM replaced by TO
	FROM=$2 TO=$3 LC_ALL=C awk 'BEGIN { from = ENVIRON["FROM"]; to = ENVIRON["TO"] }
		(i = index($0, from)) { $0 = substr($0, 1, i - 1) to substr($0, i + length(from)); n++ }
		{ print } END { exit n == 0 }' "$action/action.yml" >"$work/$1.yml" ||
		check "control $1: the text to replace is in action.yml" false
	copy_action "$work/$1" "$work/$1.yml"
}
mutant m-run "run: 'bash \"\${GITHUB_ACTION_PATH}/scan.sh\"'" $'run: |\n        bash "${GITHUB_ACTION_PATH}/scan.sh" ${{ inputs.args }}'
run_action m-run "$work/stub" "$work/m-run" -- args="\$(touch $work/pwned-m-run)"
check "control: an expression in a run: block is executed by the injection test" [ -e "$work/pwned-m-run" ]
check "control: an expression in a run: block is found by the static check" [ -n "$(run_expressions "$work/m-run.yml")" ]
mutant m-code 'EXIT_CODE: ${{ steps.scan.outputs.exit-code }}' 'EXIT_CODE: "0"'
run_action m-code "$work/real" "$work/m-code" -- path="$work/fixtures/high"
check "control: a constant exit code in the last step is caught" [ "$(step 'Fail on findings')" != 1 ]
mutant m-if 'if: ${{ always() }}' 'if: ${{ false }}'
run_action m-if "$work/real" "$work/m-if" -- path="$work/fixtures/high"
check "control: a last step that never runs is caught" [ "$(step 'Fail on findings')" != 1 ]
mutant m-out 'value: ${{ steps.scan.outputs.findings }}' 'value: ${{ steps.scan.outputs.finding }}'
run_action m-out "$work/real" "$work/m-out" -- path="$work/fixtures/high"
check "control: a wrong output mapping is caught" [ -z "$(aout findings)" ]

mutant m-uses 'uses: github/codeql-action/upload-sarif@' $'uses: actions/upload-artifact@v4\n    - uses: github/codeql-action/upload-sarif@'
check "control: a tag reference of another action is caught" [ -n "$(unpinned_uses "$work/m-uses.yml")" ]
other=$(printf 'f%.0s' {1..40})
mutant m-commit "upload-sarif@$upload_ref" "upload-sarif@$other"
check "control: upload-sarif at another commit is caught" [ -n "$(unpinned_uses "$work/m-commit.yml")" ]
check "control: upload-sarif at the expected commit is accepted" [ -z "$(upload_ref=$other && unpinned_uses "$work/m-commit.yml")" ]

# 11. fixture_release.sh changes the pins in checksums.txt only on a GitHub runner. A copy is run, and
# openssl fails there, so that no server starts even if the script goes on.
mkdir -p "$work/release/test" "$work/release/bin"
cp "$here/fixture_release.sh" "$work/release/test/"
cp "$action/checksums.txt" "$work/release/checksums.txt"
printf '#!/usr/bin/env bash\nexit 1\n' >"$work/release/bin/openssl"
chmod 0755 "$work/release/bin/openssl"
fixture_release() { # fixture_release [VAR=VALUE...]
	env -i PATH="$work/release/bin:$PATH" HOME="$work" RUNNER_OS=Linux RUNNER_ARCH=X64 "$@" \
		bash "$work/release/test/fixture_release.sh" "$real" 0.0.1 "$work/release/out" >"$work/release/log" 2>&1
}
check "fixture release off a runner: refused" [ "$(fixture_release; printf '%s' "$?")" = 2 ]
check "fixture release off a runner: says why" grep -q 'GITHUB_ACTIONS' "$work/release/log"
check "fixture release off a runner: checksums.txt unchanged" cmp -s "$action/checksums.txt" "$work/release/checksums.txt"
fixture_release GITHUB_ACTIONS=true || true
check "control: on a runner the digest is appended" grep -qE '^[0-9a-f]{64}  secruna_0\.0\.1_linux_amd64\.tar\.gz$' "$work/release/checksums.txt"

# It needs Python 3.7 or later: python3, or python where python3 is missing or a stub that fails, as on Windows.
# Without one it stops before it changes the pins.
py=$(command -v python3) && "$py" -I -c '' 2>/dev/null || py=$(command -v python)
printf '#!/usr/bin/env bash\nexit 49\n' >"$work/release/bin/python3"
printf '#!/usr/bin/env bash\nexec "%s" "$@"\n' "$py" >"$work/release/bin/python"
chmod 0755 "$work/release/bin/python3" "$work/release/bin/python"
cp "$action/checksums.txt" "$work/release/checksums.txt"
fixture_release GITHUB_ACTIONS=true || true
check "fixture release, python3 fails: python packs the release" grep -qF secruna_0.0.1_linux_amd64 "$work/release/checksums.txt"
cp "$work/release/bin/python3" "$work/release/bin/python"
cp "$action/checksums.txt" "$work/release/checksums.txt"
check "fixture release without Python: refused" [ "$(fixture_release GITHUB_ACTIONS=true; printf '%s' "$?")" = 2 ]
check "fixture release without Python: says why" grep -qF 'Python 3.7' "$work/release/log"
check "fixture release without Python: checksums.txt unchanged" cmp -s "$action/checksums.txt" "$work/release/checksums.txt"

# 11a. e2e.sh, the steps that the jobs share around `uses: ./integrations/scan-action`. fixture and check
# run here with run_action.sh between them, on a path that creates the file pwned if a shell evaluates it.
hostile='fixture-high-$(touch${IFS}pwned)'
mkdir -p "$work/e2e/temp" "$work/e2e/cwd"
check "e2e fixture: created" env RUNNER_TEMP="$work/e2e/temp" bash "$here/e2e.sh" fixture
run_action e2e "$work/real" -- path="$work/e2e/temp/$hostile" fail-on=critical format=sarif,json \
	sarif-category=e2e/secruna-action
e2e_check() { # e2e_check [VAR=VALUE...]: the check with the outputs of the run above, unless replaced
	(cd "$work/e2e/cwd" && env RUNNER_TEMP="$work/e2e/temp" EXIT_CODE="$(aout exit-code)" \
		FINDINGS="$(aout findings)" FAIL_ON_COUNT="$(aout fail-on-count)" SARIF_FILE="$(aout sarif-file)" \
		JSON_FILE="$(aout json-file)" MARKDOWN_FILE="$(aout markdown-file)" "$@" \
		bash "$here/e2e.sh" check >"$work/e2e/check.log" 2>&1)
}
e2e_refuses() { ! e2e_check "$@" && grep -q '^e2e: ' "$work/e2e/check.log"; }
check "e2e check: passes on the outputs of the action" e2e_check
printf '{}\n' >"$work/e2e/other"
for wrong in EXIT_CODE=1 EXIT_CODE= FINDINGS=0 FINDINGS= FINDINGS=x FAIL_ON_COUNT=1 FAIL_ON_COUNT= \
	SARIF_FILE= JSON_FILE= MARKDOWN_FILE= SARIF_FILE="$work/e2e/other" JSON_FILE="$work/e2e/other" \
	MARKDOWN_FILE="$work/e2e/other"; do
	check "control: e2e check refuses ${wrong%%=*}=$(basename -- "${wrong#*=}")" e2e_refuses "$wrong"
done
for dir in cwd temp; do
	: >"$work/e2e/$dir/pwned"
	check "control: e2e check refuses a file pwned in $dir" e2e_refuses
	rm "$work/e2e/$dir/pwned"
done
# prepare serves the binary as the default version of action.yml, whatever that is.
tree="$work/e2e/tree" prepared="$work/e2e/prepared"
mkdir -p "$tree/integrations/scan-action/test" "$tree/testdata/fixtures" "$prepared"
cp -R "$repo/testdata/fixtures/scan-action" "$tree/testdata/fixtures/"
check "e2e.sh: copied" cp "$here/e2e.sh" "$tree/integrations/scan-action/test/"
sed "s/default: \"$default\"/default: \"0.77.0\"/" "$yml" >"$tree/integrations/scan-action/action.yml"
printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$@" >"$RUNNER_TEMP/served"\n' \
	>"$tree/integrations/scan-action/test/fixture_release.sh"
prepare() {
	RUNNER_TEMP="$prepared" bash "$tree/integrations/scan-action/test/e2e.sh" prepare /build/secruna \
		>"$work/e2e/prepare.log" 2>&1
}
check "e2e prepare: runs" prepare
check "e2e prepare: serves the default version of action.yml" \
	[ "$(cat "$prepared/served" 2>/dev/null)" = $'/build/secruna\n0.77.0\n'"$prepared/release" ]
check "e2e prepare: the fixture is a git work tree" [ -d "$prepared/$hostile/.git" ]
rm -rf "$prepared" && mkdir "$prepared"
printf 'inputs:\n' >"$tree/integrations/scan-action/action.yml"
check "e2e prepare without a default version: refused" [ "$(prepare; printf '%s' "$?")" = 2 ]
check "e2e prepare without a default version: nothing is served" [ ! -e "$prepared/served" ]
# The step that calls the action and the environment of the check stay in the workflows: they must be the same
# in the Linux job of action-test.yml and in the macOS and Windows jobs of platforms.yml.
shared_steps() { # one line per job: from the uses: line to the check, without step names and shell:
	awk '{ sub(/\r$/, "") }
		/^ +uses: \.\/integrations\/scan-action( |$)/ { on = 1; text = "" }
		on && !/^ +(- name|shell):/ { line = $0; sub(/^ +/, "", line); text = text "|" line }
		on && /e2e\.sh check$/ { print text; on = 0 }' \
		"$repo/.github/workflows/action-test.yml" "$repo/.github/workflows/platforms.yml"
}
check "workflows: three jobs call the action and check it" [ "$(shared_steps | wc -l | tr -d ' ')" = 3 ]
check "workflows: with the same inputs and environment" [ "$(shared_steps | sort -u | wc -l | tr -d ' ')" = 1 ]

check "workload identity upload permission and flags" bash "$here/workload_test.sh"

# 12. A pull request cannot weaken the scan that checks it. The workflows run this file only, so the
# security test runs from here; it needs jq and a binary without a suffix, so not on Windows.
if [[ $exe == *.exe ]]; then
	printf 'not run on Windows: pr_weakening_test.sh\n'
else
	check "a pull request cannot weaken the scan (pr_weakening_test.sh)" bash "$here/pr_weakening_test.sh" "$real"
fi

if [[ $failed -ne 0 ]]; then
	printf 'scan_test: FAILED\n'
	exit 1
fi
printf 'scan_test: all cases passed\n'
