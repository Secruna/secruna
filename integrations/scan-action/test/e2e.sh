#!/usr/bin/env bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
#
# The steps around `uses: ./integrations/scan-action` that the Linux job of action-test.yml and the
# macOS and Windows jobs of platforms.yml share (scan-engine §10.1, FR-1.15). RUNNER_TEMP is set.
#   e2e.sh prepare BINARY  serves BINARY as the action's default version (fixture_release.sh, step
#                          output base), then does what `fixture` does
#   e2e.sh fixture         copies the fixture with a high finding into a new git work tree
#   e2e.sh check           checks the action's outputs, given as EXIT_CODE, FINDINGS, FAIL_ON_COUNT,
#                          SARIF_FILE, JSON_FILE and MARKDOWN_FILE, for fail-on: critical
# Exit 0 done, 1 a check failed, 2 cannot run.
set -euo pipefail

here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
action=$(dirname -- "$here")
# A directory name that runs `touch pwned` if a shell ever evaluates the path input.
# shellcheck disable=SC2016 # not expanded: that is the point
name='fixture-high-$(touch${IFS}pwned)'

stop() { # stop EXIT_CODE MESSAGE
	printf 'e2e: %s\n' "$2" >&2
	exit "$1"
}
[[ -n ${RUNNER_TEMP:-} ]] || stop 2 'RUNNER_TEMP is not set'

fixture() {
	cp -R "$action/../../testdata/fixtures/scan-action/high" "$RUNNER_TEMP/$name"
	git init -q "$RUNNER_TEMP/$name"
}

holds() { # holds FILE TEXT: FILE is written and holds TEXT
	[[ -s $1 ]] || stop 1 "a file of the outputs is missing: '$1'"
	grep -qF -- "$2" "$1" || stop 1 "$1 does not hold $2"
}

case ${1:-} in
prepare)
	[[ -n ${2:-} ]] || stop 2 'usage: e2e.sh prepare BINARY'
	version=$(sed -n '/^  version:/,/^  [a-z-]*:$/s/^    default: "\(.*\)"$/\1/p' "$action/action.yml")
	[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || stop 2 'action.yml has no default version'
	bash "$here/fixture_release.sh" "$2" "$version" "$RUNNER_TEMP/release"
	fixture
	;;
fixture) fixture ;;
check)
	printf 'exit-code=%s findings=%s fail-on-count=%s\n' "${EXIT_CODE:-}" "${FINDINGS:-}" "${FAIL_ON_COUNT:-}"
	[[ ${EXIT_CODE:-} == 0 ]] || stop 1 'exit-code is not 0'
	[[ ${FINDINGS:-} =~ ^[1-9][0-9]*$ ]] || stop 1 'findings is not at least 1'
	[[ ${FAIL_ON_COUNT:-} == 0 ]] || stop 1 'fail-on-count is not 0'
	# The path input reached secruna as data: nothing ran, and the literal path is in the result.
	[[ ! -e pwned && ! -e $RUNNER_TEMP/pwned ]] || stop 1 'the path input was evaluated by a shell'
	holds "${JSON_FILE:-}" SCN-601
	holds "${JSON_FILE:-}" "$name"
	holds "${MARKDOWN_FILE:-}" SCN-601
	holds "${SARIF_FILE:-}" e2e/secruna-action/
	;;
*) stop 2 'usage: e2e.sh prepare BINARY | fixture | check' ;;
esac
