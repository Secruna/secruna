#!/bin/sh
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
#
# The scan benchmark of scan-engine.md §11.3, the same for the CI job bench-scan (profile ci) and
# `make bench` (profile m1): generate bench-10k and bench-user when absent, build secruna, run the
# per-stage benchmark (go test -bench Scan -benchtime 5x), then run the binary five times per case and
# gate everything with tools/repo-checks/bench. Run it from the repository root.
#
#   tools/repo-checks/bench/run.sh ci|m1 [DIR [BASELINE]]
#
# DIR      fixtures and output (default .cache/bench)
# BASELINE the stored baseline (default bench/scan-GOOS-GOARCH.txt)
set -eu

case "${1:-}" in
ci | m1) profile=$1 ;;
*)
	echo "usage: tools/repo-checks/bench/run.sh ci|m1 [DIR [BASELINE]]" >&2
	exit 2
	;;
esac

dir=${2:-.cache/bench}
baseline=${3:-bench/scan-$(tools/go env GOOS)-$(tools/go env GOARCH).txt}
mkdir -p "$dir"
[ -d "$dir/bench-10k" ] || tools/go run ./tools/gen/benchrepo --seed 1 --out "$dir/bench-10k"
[ -d "$dir/bench-user" ] || tools/go run ./tools/gen/benchhome --seed 1 --out "$dir/bench-user"
tools/go build -o dist/secruna ./cmd/secruna

if ! tools/go test ./internal/scan/... -run XXX -bench Scan -benchtime 5x -args "$dir/bench-10k" >"$dir/scan-bench.txt" 2>&1; then
	cat "$dir/scan-bench.txt"
	echo "bench-scan: the per-stage benchmark failed" >&2
	exit 1
fi
grep -E '^(goos|goarch|pkg|cpu|Benchmark)' "$dir/scan-bench.txt"

exec tools/go run ./tools/repo-checks/bench --profile "$profile" --binary dist/secruna \
	--repo "$dir/bench-10k" --home "$dir/bench-user" --bench "$dir/scan-bench.txt" --baseline "$baseline"
