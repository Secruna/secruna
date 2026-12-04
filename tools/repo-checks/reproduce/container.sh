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

toolchain=$(awk '$1 == "toolchain" { print $2 }' go.mod)
pin=$(awk '$1 == "goreleaser" { print $2 }' tools/pinned-tools.txt)
if [ -z "$toolchain" ] || [ -z "$pin" ]; then
	echo "container.sh: no toolchain line in go.mod or no goreleaser pin in tools/pinned-tools.txt" >&2
	exit 2
fi

# Use the same installer as CI, including CGO_ENABLED=0 and checksum verification.
export GOTOOLCHAIN="$toolchain" GOFLAGS=-mod=readonly
BIN="$PWD/bin" sh tools/pins.sh install goreleaser
bin/goreleaser release $snapshot --clean --skip=$skip
