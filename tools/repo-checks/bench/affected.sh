#!/bin/sh
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
#
# Prints run=true when the change from BASE to HEAD can alter what the job bench-scan measures, else
# run=false. It lists what is safe to leave out, not what to measure: only a change whose every path
# lies under docs/ or integrations/ or is a Markdown file at the root is left out, because no
# measured package lives there. A path it does not know, and an empty diff, measure. A base that git
# cannot read is an error without an answer.
#
#   tools/repo-checks/bench/affected.sh BASE
set -eu

if [ $# -ne 1 ] || [ -z "$1" ]; then
	echo "usage: tools/repo-checks/bench/affected.sh BASE" >&2
	exit 2
fi
base=$(git rev-parse --verify --quiet --end-of-options "$1^{commit}") || {
	echo "affected: the base is not a commit" >&2
	exit 1
}

# --no-renames: a file moved out of the scan counts at its old path too.
changed=$(git -c core.quotePath=false diff --no-renames --name-only "$base" HEAD --)
if [ -n "$changed" ] && ! printf '%s\n' "$changed" | grep -Evq '^(docs/|integrations/|[^/]+\.md$)'; then
	echo "run=false"
else
	echo "run=true"
fi
