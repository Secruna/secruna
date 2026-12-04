#!/bin/sh
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
# Pin the CLI used for packing and online API validation.
set -eu
[ "$#" -eq 2 ] || { echo 'usage: tool.sh pack SOURCE | validate PACKED_ORB' >&2; exit 2; }
case $1 in pack|validate) ;; *) exit 2 ;; esac
CLI_VERSION=0.1.31151
# Do not consume a developer's CLI configuration or credentials.
work=$(mktemp -d)
trap 'rm -rf "$work"' 0
identity=$(HOME=$work CIRCLECI_CLI_TOKEN= circleci --skip-update-check version) || exit 2
case $identity in "$CLI_VERSION"|"$CLI_VERSION+"*|"$CLI_VERSION "*) ;; *) echo 'orb tooling: CircleCI CLI version mismatch' >&2; exit 2 ;; esac
HOME=$work CIRCLECI_CLI_TOKEN= circleci --skip-update-check orb "$1" "$2"
