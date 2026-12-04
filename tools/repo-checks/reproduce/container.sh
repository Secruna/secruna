#!/bin/sh
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
#
# Runs inside the clean container of `make reproduce` (sdl.md §5.1), in a fresh clone of the
# released commit: the Go toolchain of that commit's go.mod and the GoReleaser of that commit's
# tools/pinned-tools.txt (both fetched through the module proxy and checked against the checksum
# database) build the five binaries into dist/release. The comparison runs on the host afterwards.
#
#     container.sh release|snapshot
set -eu

case "${1:-}" in
release) skip=publish,docker,announce snapshot= ;;
snapshot) skip=docker snapshot=--snapshot ;;
*)
	echo "container.sh: want release or snapshot" >&2
	exit 2
	;;
esac

toolchain=$(awk '$0 !~ /^[[:space:]]*(#|$)/ && $1 == "toolchain" && NF == 2 { n++; v = $2 } END { if (n == 1) print v }' go.mod)
pin=$(awk '$0 !~ /^[[:space:]]*(#|$)/ && $1 == "goreleaser" && NF == 2 { n++; v = $2 } END { if (n == 1) print v }' tools/pinned-tools.txt)
if [ -z "$toolchain" ] || [ -z "$pin" ]; then
	echo "container.sh: no toolchain line in go.mod or no goreleaser pin in tools/pinned-tools.txt" >&2
	exit 2
fi
case "$toolchain" in
go[0-9]*) ;;
*)
	echo "container.sh: invalid toolchain line in go.mod" >&2
	exit 2
	;;
esac
case "$pin" in
*@*) ;;
*)
	echo "container.sh: goreleaser pin must be module@version" >&2
	exit 2
	;;
esac

# Use the same installer as CI, including CGO_ENABLED=0 and checksum verification.
# Keep module fetches pinned to the proxy and checksum database for goreleaser too,
# and mark the bind-mounted worktree safe for git under --user.
export GOTOOLCHAIN="$toolchain" GOFLAGS=-mod=readonly \
	GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org \
	GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$PWD"
BIN="$PWD/bin" sh tools/pins.sh install goreleaser
bin/goreleaser release $snapshot --clean --skip=$skip
