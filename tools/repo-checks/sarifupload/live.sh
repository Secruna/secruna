#!/usr/bin/env bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
#
# Live run of the SARIF upload test (scan-engine.md §6.1 and §13.9; PRD §9.3 criterion 5).
# Run by the job `upload` of .github/workflows/sarif-upload.yml from the repository root:
#
#     live.sh SECRUNA_BINARY SARIFUPLOAD_BINARY WORK_DIR
#
# Environment: TEST_REPO (owner/name of the public test repository), GH_TOKEN (token restricted to that
# repository: contents and code-scanning alerts, read and write; administration, read). Steps:
#   0. before every push, refuse unless GitHub Actions is disabled on TEST_REPO (sarifupload actions-off);
#      before the first one, read the alerts an earlier run left, so that the result names its start;
#   1. materialise the corpus fixture ms-actions-writeup as a git repository, force-push it to the default
#      branch of TEST_REPO, scan it and upload the SARIF through the code-scanning API; read the alerts;
#   2. upload the same SARIF for the same commit again; read the alerts;
#   3. insert MOVE_LINES comment lines at the top of MOVE_PATH, commit, push, scan, upload; read the alerts;
#   4. run the checker over the alert lists. Its exit code is the result.
# Every failure exits non-zero: nothing here can end in a pass without the checker's exit 0.
set -euo pipefail
shopt -s inherit_errexit

secruna=$1
checker=$2
work=$3

fixture=testdata/fixtures/corpus/ms-actions-writeup
move_path=.github/workflows/agent-review.yml
move_lines=2
ref=refs/heads/main

if [ -z "${GH_TOKEN:-}" ]; then
	echo "sarif-upload: the environment sarif-upload holds no SARIF_TEST_TOKEN: failing closed" >&2
	exit 1
fi

if ! printf '%s' "${TEST_REPO:-}" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'; then
	echo "sarif-upload: SARIF_TEST_REPOSITORY is not of the form owner/name: failing closed" >&2
	exit 1
fi

repo=$work/repo
mkdir -p "$repo"

# A path segment that starts with dot- stands for one that starts with a dot (testdata/fixtures/corpus/README.md).
(cd "$fixture/tree" && find . -type f) | while IFS= read -r file; do
	target=$repo/$(printf '%s' "${file#./}" | sed -E 's#(^|/)dot-#\1.#g')
	mkdir -p "$(dirname "$target")"
	cp "$fixture/tree/$file" "$target"
done

export GIT_AUTHOR_NAME=sarif-upload-test GIT_AUTHOR_EMAIL=sarif-upload-test@example.com
export GIT_COMMITTER_NAME=sarif-upload-test GIT_COMMITTER_EMAIL=sarif-upload-test@example.com
gh auth setup-git
git -C "$repo" init -q -b main
git -C "$repo" add -A
git -C "$repo" commit -q -m "Corpus fixture ms-actions-writeup (SARIF upload test)"

# The fixture's .github/workflows/agent-review.yml is a deliberately vulnerable incident reproduction
# (pull_request_target, contents: write). Pushed to a repository with GitHub Actions enabled it would be a live
# workflow that anyone can trigger with a pull request. Every push therefore first asks GitHub whether Actions is
# disabled on the test repository and refuses to push unless the answer is an explicit "enabled": false.
require_actions_off() {
	gh api "repos/$TEST_REPO/actions/permissions" > "$work/actions-permissions.json"
	"$checker" actions-off -permissions "$work/actions-permissions.json" >&2
}

push() {
	require_actions_off
	git -C "$repo" push -q --force "https://github.com/$TEST_REPO.git" "HEAD:$ref"
	git -C "$repo" rev-parse HEAD
}

scan() {
	local status=0
	# The scanner gets no token: it needs none, and it is the binary of the commit under test.
	env -u GH_TOKEN "$secruna" scan --deterministic --fail-on none --output "sarif=$1" "$repo" > /dev/null || status=$?
	if [ "$status" -ne 0 ]; then
		echo "sarif-upload: secruna scan exited with $status" >&2
		exit 1
	fi
}

# upload SARIF_FILE COMMIT: upload through the API and wait until GitHub has processed it.
upload() {
	local id status attempt
	gzip -c "$1" | base64 -w0 > "$work/sarif.b64"
	id=$(jq -n --rawfile sarif "$work/sarif.b64" --arg sha "$2" --arg ref "$ref" \
		'{commit_sha: $sha, ref: $ref, sarif: $sarif}' |
		gh api --method POST "repos/$TEST_REPO/code-scanning/sarifs" --input - --jq .id)
	for attempt in $(seq 1 60); do
		status=$(gh api "repos/$TEST_REPO/code-scanning/sarifs/$id" --jq .processing_status)
		case $status in
		complete) return 0 ;;
		failed)
			echo "sarif-upload: GitHub reports the upload $id as failed" >&2
			exit 1
			;;
		esac
		echo "sarif-upload: upload $id is $status (attempt $attempt)"
		sleep 10
	done
	echo "sarif-upload: upload $id not processed within 10 minutes: failing closed" >&2
	exit 1
}

alerts_url="repos/$TEST_REPO/code-scanning/alerts?tool_name=Secruna%20Scan&ref=$ref&per_page=100"

# alerts FILE: every alert of the tool on the branch, pages joined into one array.
alerts() {
	gh api --paginate "$alerts_url" | jq -s 'add // []' > "$1"
}

# alerts_before FILE: the alerts before the first upload. The state of the test repository persists across runs.
# GitHub answers "no analysis found" while nothing was ever uploaded: no alerts. Any other error is unknown
# (null): the checker reports it as not-assessed, never as a start without alerts.
alerts_before() {
	if gh api --paginate "$alerts_url" > "$work/before.pages"; then
		jq -s 'add // []' "$work/before.pages" > "$1"
	elif jq -e '.message == "no analysis found"' "$work/before.pages" > /dev/null 2>&1; then
		echo '[]' > "$1"
	else
		echo "sarif-upload: the alerts before the first upload are not readable: start unknown" >&2
		echo null > "$1"
	fi
}

alerts_before "$work/before.json"
scan "$work/first.sarif"
commit=$(push)
upload "$work/first.sarif" "$commit"
alerts "$work/first.json"

upload "$work/first.sarif" "$commit"
alerts "$work/second.json"

{
	printf '# Moved-line step of the SARIF upload test.\n'
	printf '#\n'
	cat "$repo/$move_path"
} > "$work/moved.yml"
mv "$work/moved.yml" "$repo/$move_path"
git -C "$repo" commit -q -a -m "Move every line of $move_path down by $move_lines"
scan "$work/moved.sarif"
commit=$(push)
upload "$work/moved.sarif" "$commit"
alerts "$work/moved.json"

jq -n --slurpfile before "$work/before.json" --slurpfile first "$work/first.json" \
	--slurpfile second "$work/second.json" --slurpfile moved "$work/moved.json" \
	'{before: $before[0], first: $first[0], second: $second[0], moved: $moved[0]}' > "$work/session.json"

# The session as one log line, reduced to the fields of the sessions in testdata, so that a real run can be
# recorded there. The test repository and its alerts are public.
printf 'sarif-upload: session '
jq -c 'map_values(if . == null then null else map({number, state, rule: {id: .rule.id}, tool: {name: .tool.name},
	most_recent_instance: (.most_recent_instance | {ref, location})}) end)' "$work/session.json"

"$checker" -expected "$fixture/expected.json" -session "$work/session.json" \
	-move-path "$move_path" -move-lines "$move_lines"
