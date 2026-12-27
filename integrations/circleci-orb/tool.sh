#!/bin/sh
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
# Pin the CLI used for packing and online API validation.
set -eu
[ "$#" -eq 2 ] || { echo 'usage: tool.sh pack SOURCE | validate PACKED_ORB' >&2; exit 2; }
case $1 in pack|validate) ;; *) exit 2 ;; esac
# Exact release; the version line is "circleci RELEASE (COMMIT)".
CLI_RELEASE=1.23.0
LC_ALL=C
export LC_ALL
token=${CIRCLE_TOKEN:-}
if [ "$1" = validate ] && [ -z "$token" ]; then
    echo 'orb tooling: validate needs CIRCLE_TOKEN in the environment' >&2
    exit 2
fi
# Do not consume a developer's CLI configuration, credentials or API host: drop every CIRCLE*
# variable and use empty configuration directories. Only validate gets the token back, below.
for name in $(env | sed -n 's/^\(CIRCLE[A-Za-z0-9_]*\)=.*/\1/p'); do
    unset "$name"
done
work=$(mktemp -d "${TMPDIR:-/tmp}/secruna-orb-tool.XXXXXX") || exit 2
trap 'rm -rf "$work"' 0
HOME=$work XDG_CONFIG_HOME=$work/config
# Empty configuration directories hold no telemetry choice, so opt out here.
CIRCLECI_CLI_TELEMETRY_OPTOUT=1 DO_NOT_TRACK=1
export HOME XDG_CONFIG_HOME CIRCLECI_CLI_TELEMETRY_OPTOUT DO_NOT_TRACK
identity=$(circleci version) || exit 2
commit=${identity#"circleci $CLI_RELEASE ("}
commit=${commit%")"}
case $commit in *[!0-9a-f]*) commit= ;; esac
if [ "$identity" != "circleci $CLI_RELEASE ($commit)" ] || [ "${#commit}" -lt 7 ] || [ "${#commit}" -gt 40 ]; then
    echo 'orb tooling: CircleCI CLI is not the pinned release' >&2
    exit 2
fi
if [ "$1" = validate ]; then
    CIRCLE_TOKEN=$token circleci orb validate "$2"
else
    circleci orb pack "$2"
fi
