#!/usr/bin/env bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
#
# Runs the steps of a composite action.yml locally as a runner would, for the tests of scan-action
# (scan-engine §10.1). Usage: run_action.sh ACTION_DIR WORK_DIR [INPUT=VALUE...]. Bash 3.2 or later.
# Supported subset: the YAML layout of scan-action/action.yml, `shell: bash` steps, expressions
# inputs.NAME, steps.ID.outputs.NAME, github.event_name (from RUN_ACTION_EVENT_NAME),
# github.event.pull_request.base.sha and .head.sha (from RUN_ACTION_BASE_SHA and RUN_ACTION_HEAD_SHA),
# github.event.workflow_run.pull_requests[0].base.sha and .head.sha (from RUN_ACTION_RUN_BASE_SHA and
# RUN_ACTION_RUN_HEAD_SHA), and if: terms always(), success(), failure(), true, false, X == 'v', X != 'v' joined by &&. Expressions are substituted as text into env:, run: and
# with:, as the runner does, so an expression in run: is executed by the shell here too. A `uses:`
# step is not run; when its if: holds, its reference and with: go to WORK_DIR/uses.
# Writes WORK_DIR/steps (one line per step: name TAB exit code, "skipped" or "not run (uses)") and
# WORK_DIR/outputs (the action's outputs, NAME=VALUE). The caller provides PATH, RUNNER_TEMP and
# GITHUB_STEP_SUMMARY. Exit 0 when every step ran as written (whatever their exit codes), 2 for an
# unsupported construct or an undeclared input.
set -uo pipefail

action=${1:?usage: run_action.sh ACTION_DIR WORK_DIR [INPUT=VALUE...]}
work=${2:?usage: run_action.sh ACTION_DIR WORK_DIR [INPUT=VALUE...]}
shift 2
unsupported() {
	printf 'run_action: unsupported: %s\n' "$1" >&2
	exit 2
}
rm -rf "$work" && mkdir -p "$work/parsed" "$work/in" "$work/so" || exit 2

# Parse action.yml into WORK_DIR/parsed: inputs (NAME TAB default), outputs (NAME TAB value) and
# one directory per step with the files name, id, if, shell, run, uses, env and with.
LC_ALL=C awk -v dir="$work/parsed" '
function unq(v,   q, r, i, c) {
	q = substr(v, 1, 1)
	if (q != "\"" && q != "\047") { sub(/[ \t]+#.*$/, "", v); sub(/[ \t]+$/, "", v); return v }
	r = ""
	for (i = 2; i <= length(v); i++) {
		c = substr(v, i, 1)
		if (q == "\"" && c == "\\") { c = substr(v, ++i, 1); if (c != "\"" && c != "\\") bad = "escape \\" c; r = r c; continue }
		if (c == q && q == "\047" && substr(v, i + 1, 1) == "\047") { r = r c; i++; continue }
		if (c == q) return r
		r = r c
	}
	bad = "unterminated quote"
}
function kv(line, indent,   s) { s = substr(line, indent + 1); key = s; sub(/:.*/, "", key); val = s; sub(/^[^:]*:[ ]?/, "", val) }
function flush() { sub(/\n+$/, "\n", blk); printf "%s", blk > (sd "/run"); close(sd "/run"); block = 0 }
{ sub(/\r$/, "") }
block {
	if ($0 ~ /^ *$/) { blk = blk "\n"; next }
	match($0, /^ */)
	if (RLENGTH > 6) { if (!bind) bind = RLENGTH; blk = blk substr($0, bind + 1) "\n"; next }
	flush()
}
/^ *#/ || /^ *$/ { next }
/^[a-z]/ { top = $0; sub(/:.*/, "", top); next }
top == "inputs" && /^  [a-z-]+:$/ { kv($0, 2); name = key; printf "%s\t\n", name > (dir "/inputs"); next }
top == "inputs" && /^    default:/ { kv($0, 4); printf "%s\t%s\n", name, unq(val) > (dir "/inputs"); next }
top == "outputs" && /^  [a-z-]+:$/ { kv($0, 2); name = key; next }
top == "outputs" && /^    value:/ { kv($0, 4); printf "%s\t%s\n", name, unq(val) > (dir "/outputs"); next }
top == "runs" && /^    - / { n++; sd = sprintf("%s/step%02d", dir, n); system("mkdir -p \"" sd "\""); sub(/^    - /, "      ") }
top == "runs" && n && /^      [a-z-]+:/ {
	kv($0, 6); map = ""
	if (key == "env" || key == "with") { if (val != "") bad = key ": inline map"; map = key; printf "" > (sd "/" key); next }
	if (key == "run" && val ~ /^\|-?$/) { block = 1; bind = 0; blk = ""; next }
	if (key == "run" && val ~ /^[>|]/) bad = "run: " val
	printf "%s", unq(val) > (sd "/" key); close(sd "/" key); next
}
top == "runs" && n && map != "" && /^        [A-Za-z0-9_-]+:/ { kv($0, 8); printf "%s\t%s\n", key, unq(val) >> (sd "/" map); next }
top == "runs" && /^  [a-z]+:/ { kv($0, 2); if (key != "using" && key != "steps") bad = "runs." key; next }
top == "runs" { bad = "line " NR " of action.yml" }
END {
	if (block) flush()
	if (bad != "") { print bad > "/dev/stderr"; exit 2 }
}' "$action/action.yml" || unsupported "the layout of action.yml"
touch "$work/parsed/inputs" "$work/parsed/outputs"

# Inputs as files WORK_DIR/in/NAME: the defaults, then the arguments.
while IFS=$'\t' read -r name text; do printf '%s' "$text" >"$work/in/$name"; done <"$work/parsed/inputs"
for pair in "$@"; do
	name=${pair%%=*}
	[[ $pair == *=* && $name =~ ^[a-z-]+$ && -f $work/in/$name ]] || unsupported "input $name is not declared"
	printf '%s' "${pair#*=}" >"$work/in/$name"
done

value() { # value EXPRESSION: the value of inputs.NAME or steps.ID.outputs.NAME
	local id name
	case $1 in
	inputs.*)
		name=${1#inputs.}
		[[ $name =~ ^[a-z-]+$ && -f $work/in/$name ]] || unsupported "$1"
		cat "$work/in/$name" ;;
	steps.*.outputs.*)
		id=${1#steps.} name=${1##*.outputs.}
		id=${id%%.outputs.*}
		[[ $id =~ ^[A-Za-z0-9_-]+$ && $name =~ ^[A-Za-z0-9_-]+$ ]] || unsupported "$1"
		[[ ! -f $work/so/$id/$name ]] || cat "$work/so/$id/$name" ;;
	github.event_name) printf '%s' "${RUN_ACTION_EVENT_NAME:-}" ;;
	github.event.pull_request.base.sha) printf '%s' "${RUN_ACTION_BASE_SHA:-}" ;;
	'github.event.workflow_run.pull_requests[0].base.sha') printf '%s' "${RUN_ACTION_RUN_BASE_SHA:-}" ;;
	github.event.pull_request.head.sha) printf '%s' "${RUN_ACTION_HEAD_SHA:-}" ;;
	'github.event.workflow_run.pull_requests[0].head.sha') printf '%s' "${RUN_ACTION_RUN_HEAD_SHA:-}" ;;
	*) unsupported "expression $1" ;;
	esac
}
trim() { # trim TEXT: without leading and trailing blanks, into $trimmed
	trimmed=${1#"${1%%[! ]*}"}
	trimmed=${trimmed%"${trimmed##*[! ]}"}
}
subst() { # subst TEXT: every ${{ EXPRESSION }} replaced by its value, as text, into $substituted
	local s=$1 e v
	substituted=''
	while [[ $s == *'${{'* ]]; do
		substituted+=${s%%'${{'*}
		s=${s#*'${{'}
		[[ $s == *'}}'* ]] || unsupported "unterminated expression"
		e=${s%%'}}'*}
		s=${s#*'}}'}
		trim "$e"
		v=$(value "$trimmed" && printf x) || exit 2
		substituted+=${v%x}
	done
	substituted+=$s
}
holds() { # holds IF: whether a step with this if: runs, given $failed
	local c=$1 term status=0 named=0 left right
	c=${c#'${{'} && c=${c%'}}'}
	[[ $c == *'||'* || $c == *'!'[!=]* ]] && unsupported "if: $1"
	c=${c//' && '/$'\n'}
	while IFS= read -r term; do
		trim "$term" && term=$trimmed
		case $term in
		'' | true) ;;
		false) status=1 ;;
		'always()') named=1 ;;
		'success()') named=1 && [[ $failed == 0 ]] || status=1 ;;
		'failure()') named=1 && [[ $failed == 1 ]] || status=1 ;;
		*' == '* | *' != '*)
			left=${term%% [=!]= *} right=${term#* [=!]= }
			[[ $right =~ ^\'[^\']*\'$ ]] || unsupported "if: $term"
			right=${right:1:${#right}-2}
			left=$(value "$left") || exit 2
			if [[ $term == *' == '* ]]; then [[ $left == "$right" ]] || status=1; else [[ $left != "$right" ]] || status=1; fi ;;
		*) unsupported "if: $term" ;;
		esac
	done <<<"$c"
	[[ $named == 1 || $failed == 0 ]] || status=1
	return $status
}

failed=0 path=$PATH
: >"$work/steps" && : >"$work/uses" && : >"$work/path"
for sd in "$work"/parsed/step*; do
	[[ -d $sd ]] || continue
	for f in name id if shell run uses env with; do [[ -f $sd/$f ]] || : >"$sd/$f"; done
	name=$(cat "$sd/name") id=$(cat "$sd/id")
	if ! holds "$(cat "$sd/if")"; then
		printf '%s\tskipped\n' "$name" >>"$work/steps"
		continue
	fi
	if [[ -s $sd/uses ]]; then
		printf 'uses=%s\n' "$(cat "$sd/uses")" >>"$work/uses"
		while IFS=$'\t' read -r key text; do
			subst "$text"
			printf '%s=%s\n' "$key" "$substituted" >>"$work/uses"
		done <"$sd/with"
		printf '%s\tnot run (uses)\n' "$name" >>"$work/steps"
		continue
	fi
	[[ $(cat "$sd/shell") == bash ]] || unsupported "shell of step $name"
	envs=()
	while IFS=$'\t' read -r key text; do
		subst "$text"
		envs+=("$key=$substituted")
	done <"$sd/env"
	subst "$(cat "$sd/run")"
	printf '%s\n' "$substituted" >"$sd/script"
	: >"$sd/output"
	env ${envs[@]+"${envs[@]}"} PATH="$path" GITHUB_ACTION_PATH="$action" GITHUB_OUTPUT="$sd/output" \
		GITHUB_PATH="$work/path" bash --noprofile --norc -eo pipefail "$sd/script"
	code=$?
	printf '%s\t%s\n' "$name" "$code" >>"$work/steps"
	[[ $code == 0 ]] || failed=1
	if [[ -n $id ]]; then
		mkdir -p "$work/so/$id"
		while IFS= read -r line; do
			[[ $line =~ ^([A-Za-z0-9_-]+)=(.*)$ ]] || unsupported "output line of step $name"
			printf '%s' "${BASH_REMATCH[2]}" >"$work/so/$id/${BASH_REMATCH[1]}"
		done <"$sd/output"
	fi
	while IFS= read -r dir; do path=$dir:$path; done <"$work/path"
	: >"$work/path"
done

: >"$work/outputs"
while IFS=$'\t' read -r name text; do
	subst "$text"
	printf '%s=%s\n' "$name" "$substituted" >>"$work/outputs"
done <"$work/parsed/outputs"
exit 0
