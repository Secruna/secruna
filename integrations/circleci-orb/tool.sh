#!/bin/sh
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
# Pin the CLI used for packing and online API validation.
set -eu
[ "$#" -eq 2 ] || { echo 'usage: tool.sh pack SOURCE | validate PACKED_ORB' >&2; exit 2; }
case $1 in pack|validate) ;; *) exit 2 ;; esac
# Exact release and source commit; only the packager label in parentheses may vary.
CLI_RELEASE=0.1.31151+591d7b2
# Do not consume a developer's CLI configuration or credentials.
work=$(mktemp -d "${TMPDIR:-/tmp}/secruna-orb-tool.XXXXXX") || exit 2
trap 'rm -rf "$work"' 0
identity=$(HOME=$work CIRCLECI_CLI_TOKEN= circleci --skip-update-check version) || exit 2
case $identity in
    "$CLI_RELEASE"|"$CLI_RELEASE (release)"|"$CLI_RELEASE (homebrew)"|"$CLI_RELEASE (source)") ;;
    *) echo 'orb tooling: CircleCI CLI is not the pinned release' >&2; exit 2 ;;
esac
HOME=$work CIRCLECI_CLI_TOKEN= circleci --skip-update-check orb "$1" "$2"
