#!/bin/sh
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
#
# The scan benchmark of scan-engine.md §11.3, the same for the CI job bench-scan (profile ci) and
# `make bench` (profile m1): generate bench-10k and bench-user when absent, build secruna, run the
# per-stage benchmark (go test -bench Scan -benchtime 5x), then run the binary five times per case and
# gate everything with tools/repo-checks/bench. Run it from the repository root.
#
#   tools/repo-checks/bench/run.sh ci|m1|negctl [DIR [BASELINE]]
#
# DIR      fixtures and output (default $TMPDIR/secruna-bench); never inside the work tree
# BASELINE the stored baseline (default bench/scan-GOOS-GOARCH.txt)
#
# negctl is the gate's negative control on this machine's own measurement,
# independent of the stored baseline: a run with a 2 s sleep inside the walk
# (above the walk budget of both profiles, 1.6 s on CI) must fail stage walk,
# and a baseline 25 % faster than the normal run must fail every stage.
set -eu

case "${1:-}" in
ci | m1 | negctl) profile=$1 ;;
*)
	echo "usage: tools/repo-checks/bench/run.sh ci|m1|negctl [DIR [BASELINE]]" >&2
	exit 2
	;;
esac

dir=${2:-${TMPDIR:-/tmp}/secruna-bench}
mkdir -p "$dir"
# go test runs each package in its own directory, so every path handed to go is absolute. Fixtures
# inside the work tree would enter the copy of the tree that the structure check makes for its
# generated-files rule (bench-10k holds its own .git), so a directory inside the tree is refused.
dir=$(cd "$dir" && pwd -P)
case "$dir/" in
"$(pwd -P)/"*)
	echo "bench-scan: the fixture directory lies inside the work tree; choose one outside it" >&2
	exit 2
	;;
esac
baseline=${3:-bench/scan-$(tools/go env GOOS)-$(tools/go env GOARCH).txt}

# fixture NAME GENERATOR: generate NAME into a scratch directory and move it into place only when
# the generator succeeded, so an interrupted run leaves no partial tree that a later run would measure.
fixture() {
	[ -d "$dir/$1" ] && return 0
	rm -rf "$dir/$1.partial"
	tools/go run "./tools/gen/$2" --seed 1 --out "$dir/$1.partial"
	mv "$dir/$1.partial" "$dir/$1"
}
fixture bench-10k benchrepo
fixture bench-user benchhome

# bench OUT [WALK-DELAY]: the per-stage benchmark into OUT.
bench() {
	if ! tools/go test ./internal/scan/... -run XXX -bench Scan -benchtime 5x -args "$dir/bench-10k" ${2:+"$2"} >"$1" 2>&1; then
		cat "$1"
		echo "bench-scan: the per-stage benchmark failed" >&2
		exit 1
	fi
	grep -E '^(goos|goarch|pkg|cpu|Benchmark)' "$1"
}

if [ "$profile" = negctl ]; then
	bench "$dir/scan-bench.txt"
	bench "$dir/scan-bench-slowed.txt" 2s
	exec tools/go run ./tools/repo-checks/bench negctl --profile ci --bench "$dir/scan-bench.txt" \
		--slowed "$dir/scan-bench-slowed.txt" --stage walk --factor 1.25
fi

tools/go build -o dist/secruna ./cmd/secruna
bench "$dir/scan-bench.txt"

exec tools/go run ./tools/repo-checks/bench --profile "$profile" --binary dist/secruna \
	--repo "$dir/bench-10k" --home "$dir/bench-user" --bench "$dir/scan-bench.txt" --baseline "$baseline"
