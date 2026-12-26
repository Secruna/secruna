#!/usr/bin/env bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
#
# The Scan step of secruna/scan-action (scan-engine §10.1, FR-1.15). Inputs come from INPUT_*
# variables and are never evaluated: path and args are split at blanks with globbing off, the others
# are one argument each. The scan's exit code goes to the output exit-code (the last step of the
# action exits with it); an invalid input stops here with exit code 2.
set -uo pipefail
umask 022

die() {
	printf 'secruna scan-action: %s\n' "$1" >&2
	[[ -n ${GITHUB_OUTPUT:-} ]] && printf 'exit-code=2\n' >>"$GITHUB_OUTPUT"
	exit 2
}

[[ -n ${GITHUB_OUTPUT:-} && -n ${GITHUB_STEP_SUMMARY:-} ]] || die "GITHUB_OUTPUT or GITHUB_STEP_SUMMARY is not set"
[[ -n ${RUNNER_TEMP:-} && $RUNNER_TEMP != *$'\n'* ]] || die "RUNNER_TEMP is not set"
out="$RUNNER_TEMP/secruna"
mkdir -p "$out" || die "cannot create ${out}"
md="$out/scan.md" sarif='' json=''

args=(scan --fail-on "${INPUT_FAIL_ON:-high}" --output table --output "md=$md")
case ${INPUT_UPLOAD:-false} in
true)
 [[ -n ${ACTIONS_ID_TOKEN_REQUEST_URL:-} && -n ${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-} ]] || die "upload requires permissions: id-token: write"
 args+=(--upload --upload-required --workload-identity github)
 ;;
false) ;;
*) die "upload must be true or false" ;;
esac
[[ ${INPUT_FORMAT:-} != *$'\n'* ]] || die "the input format must be one line"
IFS=', ' read -ra formats <<<"${INPUT_FORMAT:-}"
for format in ${formats[@]+"${formats[@]}"}; do
	case $format in
	sarif) sarif="$out/scan.sarif" ;;
	json) json="$out/scan.json" ;;
	md) ;;
	*) die "unknown format in the input format (expected sarif, json or md, comma-separated)" ;;
	esac
done
# An upload that has nothing to upload would pass without evidence in code scanning.
case ${INPUT_UPLOAD_SARIF:-false} in
true) [[ -n $sarif ]] || die "upload-sarif: true needs sarif in the input format" ;;
false) ;;
*) die "upload-sarif must be true or false" ;;
esac
rm -f "$md" "$out/scan.sarif" "$out/scan.json" "$out/counts.json"
[[ -n $sarif ]] && args+=(--output "sarif=$sarif" --sarif-category "${INPUT_CATEGORY:-secruna-scan}")
# findings and fail-on-count come from the JSON result, written even when json is not selected.
args+=(--output "json=${json:-$out/counts.json}")

# A pull request cannot weaken the scan that checks it (scan-engine §10.1, ADR 0021, SEC-16).
privileged='secruna/scan-action does not run on privileged triggers: the workflow would scan untrusted code with a token that can write. Set allow-privileged-trigger: true only if the job has no secrets and a read-only token.'
case ${EVENT_NAME:-} in
pull_request_target | workflow_run) [[ ${INPUT_ALLOW_PRIVILEGED:-false} == true ]] || die "$privileged" ;;
esac

# Extraction is shared with other CI surfaces; Scan owns manifest validation and comparison.
from_base() {
	local base="$out/base" baseline=${INPUT_BASELINE:-} message
	[[ -z $baseline ]] || baseline=${baseline#./}
	rm -rf "$base" || die "cannot create ${base}"
	message=$("${GITHUB_ACTION_PATH}/secruna-pr-base" "${BASE_SHA:-}" "$base" "$baseline" 2>&1) || die "$message"
	args+=(--pr-base-dir "$base")
}
case ${EVENT_NAME:-} in
pull_request | pull_request_target) from_base ;;
workflow_run) BASE_SHA=${RUN_BASE_SHA:-} from_base ;; # allowed above; ADR 0021 point 3
*) [[ -z ${INPUT_BASELINE:-} ]] || args+=(--baseline "$INPUT_BASELINE") ;;
esac

set -f
# shellcheck disable=SC2206 # word splitting of args and path is the documented behaviour; globbing is off
extra=(${INPUT_ARGS:-}) paths=(${INPUT_PATH:-})
set +f
[[ ${#paths[@]} -gt 0 ]] || paths=(.)

# On a privileged trigger the default checkout is the base branch: its scan would pass without the
# change. Every path must be in a work tree at the head of the pull request or at a merge of it.
check_head() {
	local want=$1 path commit
	[[ $want =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] || die "the head commit of the pull request is unknown"
	for path in "${paths[@]}"; do
		[[ $(git -C "$path" rev-parse --verify --quiet HEAD 2>/dev/null) != "$want" ]] || continue
		commit=$(git -C "$path" cat-file commit HEAD 2>/dev/null) || commit=''
		commit=${commit%%$'\n\n'*} # the header, without the message
		[[ $commit$'\n' == *$'\n'"parent $want"$'\n'* ]] ||
			die "the checked-out commit is not the head of the pull request; check out its head commit"
	done
}
case ${EVENT_NAME:-} in
pull_request_target) check_head "${HEAD_SHA:-}" ;;
workflow_run) check_head "${RUN_HEAD_SHA:-}" ;;
esac

secruna "${args[@]}" ${extra[@]+"${extra[@]}"} -- "${paths[@]}"
code=$?

# Job summary: at most 1,000,000 bytes, cut at the last line boundary before the limit. Content that
# the file already holds stays and counts; the report starts on a line of its own.
limit=1000000 used=0
if [[ -s $GITHUB_STEP_SUMMARY ]]; then
	[[ -z $(tail -c 1 "$GITHUB_STEP_SUMMARY") ]] || printf '\n' >>"$GITHUB_STEP_SUMMARY"
	used=$(wc -c <"$GITHUB_STEP_SUMMARY" | tr -d ' ')
fi
if [[ -f $md ]]; then
	size=$(wc -c <"$md" | tr -d ' ')
	if [[ $((used + size)) -le $limit ]]; then
		cat "$md" >>"$GITHUB_STEP_SUMMARY"
	else
		pointer="_The report has ${size} bytes and is cut here; the full report is ${md} (output markdown-file); upload it with actions/upload-artifact to keep it._"
		keep=$((limit - used - $(printf '%s' "$pointer" | wc -c) - 2))
		[[ $keep -le 0 ]] || head -c "$keep" "$md" | LC_ALL=C awk 'NR > 1 { print prev } { prev = $0 }' >>"$GITHUB_STEP_SUMMARY"
		printf '\n%s\n' "$pointer" >>"$GITHUB_STEP_SUMMARY"
	fi
else
	md=
	printf 'Secruna Scan wrote no report (exit code %s); see the log of the Scan step.\n' "$code" >>"$GITHUB_STEP_SUMMARY"
fi

# A count of the JSON result's top-level summary, whatever the layout: one token per line, then the
# value at the path summary.NAME. Empty unless the result is one complete object holding it once.
count() {
	[[ -f ${json:-$out/counts.json} ]] || return 0
	LC_ALL=C grep -oE '"([^"\\]|\\.)*"|[][{}:,]|[^][{}:,"[:space:]]+' "${json:-$out/counts.json}" |
		LC_ALL=C awk -v k="\"$1\"" '
			$0 == "{" || $0 == "[" { depth++; if (depth == 2 && p1 == ":" && p2 == "\"summary\"") { on = 1; seen++ } }
			$0 == "}" || $0 == "]" { depth--; if (depth == 1) on = 0 }
			on && depth == 2 && p1 == ":" && p2 == k { n++; v = $0 }
			{ p2 = p1; p1 = $0 }
			END { if (depth == 0 && seen == 1 && n == 1 && v ~ /^[0-9]+$/) print v }'
}
findings=$(count total) fail_on_count=$(count fail_on_count)
if [[ -z $findings || -z $fail_on_count ]]; then
	findings='' fail_on_count=''
	printf 'secruna scan-action: the counts of the JSON result cannot be read\n' >&2
	# Without a readable result nothing shows that the scan was clean.
	[[ $code -ne 0 ]] || code=3
fi

{
	printf 'exit-code=%s\n' "$code"
	printf 'findings=%s\n' "$findings"
	printf 'fail-on-count=%s\n' "$fail_on_count"
	printf 'sarif-file=%s\n' "$([[ -n $sarif && -f $sarif ]] && printf '%s' "$sarif")"
	printf 'json-file=%s\n' "$([[ -n $json && -f $json ]] && printf '%s' "$json")"
	printf 'markdown-file=%s\n' "$md"
} >>"$GITHUB_OUTPUT"
exit 0
