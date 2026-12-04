#!/bin/sh
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
#
# Installs and verifies the pinned development tools of this repository.
#
#     tools/pins.sh install [name...]   install the named tools (default: all) into ./bin
#     tools/pins.sh verify name...      fail unless each named tool is installed at its pin
#     tools/pins.sh list                print the tool names
#
# Pins: tools/pinned-tools.txt (Go tools) and tools/python-requirements.txt (Python).
# A gate calls "verify" before it uses a tool, so that a missing tool or a tool of another
# version fails the gate instead of silently changing its result.
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
bin=${BIN:-$root/bin}
pins=$root/tools/pinned-tools.txt
requirements=$root/tools/python-requirements.txt

pin_of() {
	awk -v name="$1" '$0 !~ /^[[:space:]]*(#|$)/ && $1 == name { print $2 }' "$pins"
}

names() {
	awk '$0 !~ /^[[:space:]]*(#|$)/ { print $1 }' "$pins"
	echo zizmor
}

wanted() {
	if [ "$1" = zizmor ]; then
		cksum <"$requirements"
	else
		pin_of "$1"
	fi
}

install_one() {
	name=$1
	want=$(wanted "$name")

	if [ -z "$want" ]; then
		echo "pins: unknown tool: $name" >&2
		exit 2
	fi

	mkdir -p "$bin/.pins"
	rm -f "$bin/.pins/$name"

	if [ "$name" = zizmor ]; then
		echo "pins: installing Python tools and signing-test dependencies (hash-checked)"
		# The lock omits typing-extensions, which is needed only on older Python.
		# Keep this a trusted setup step, never an install from a test or gate.
		# Use the first supported interpreter on PATH; a bare python3 may be older.
		py=
		for cand in python3.14 python3.13 python3; do
			if command -v "$cand" >/dev/null 2>&1 &&
				"$cand" -I -B -c 'import sys; sys.exit(0 if sys.implementation.name == "cpython" and (3, 13) <= sys.version_info[:2] <= (3, 14) else 1)'; then
				py=$cand
				break
			fi
		done
		if [ -z "$py" ]; then
			echo "pins: setup needs CPython 3.13 or 3.14 on PATH" >&2
			exit 1
		fi
		"$py" -m venv --clear "$bin/.venv"
		"$bin/.venv/bin/python" -m pip install --quiet --disable-pip-version-check \
			--require-hashes --only-binary :all: -r "$requirements"
		ln -sf .venv/bin/zizmor "$bin/zizmor"
	else
		echo "pins: installing $name ($want)"
		# The user's shared caches are used here on purpose: building the tools into the
		# per-tree caches of the Makefile would cost minutes and gigabytes for every work tree.
		# Installing tools is a separate setup step that requires writable shared caches.
		(
			unset GOCACHE GOMODCACHE
			toolchain=$(awk '/^toolchain /{print $2}' "$root/go.mod")
			GOTOOLCHAIN=$toolchain GOFLAGS=-mod=readonly GOPROXY=https://proxy.golang.org \
				GOSUMDB=sum.golang.org GOBIN=$bin CGO_ENABLED=0 go install "$want"
		)
	fi

	printf '%s\n' "$want" >"$bin/.pins/$name"
}

verify_one() {
	name=$1
	want=$(wanted "$name")

	if [ -z "$want" ]; then
		echo "pins: unknown tool: $name" >&2
		exit 2
	fi

	have=$(cat "$bin/.pins/$name" 2>/dev/null || true)

	if [ "$have" != "$want" ] || [ ! -x "$bin/$name" ]; then
		echo "pins: $name is missing or is not the pinned version: run 'make setup'" >&2
		exit 2
	fi
}

command=${1:-}
[ $# -gt 0 ] && shift

case $command in
install)
	[ $# -gt 0 ] || set -- $(names)
	for name in "$@"; do install_one "$name"; done
	;;
verify)
	if [ $# -eq 0 ]; then
		echo "pins: verify needs at least one tool name" >&2
		exit 2
	fi
	for name in "$@"; do verify_one "$name"; done
	;;
list)
	names
	;;
*)
	echo "usage: tools/pins.sh install [name...] | verify name... | list" >&2
	exit 2
	;;
esac
