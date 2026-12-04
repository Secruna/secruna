#!/bin/sh
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
# Run on a native runner for each architecture; no emulation or registry writes.
set -eu
image=$1
arch=$2
version=$3
[ "$(docker image inspect --format '{{.Architecture}}' "$image")" = "$arch" ]
[ "$(docker image inspect --format '{{json .Config.Entrypoint}}' "$image")" = null ] ||
    [ "$(docker image inspect --format '{{json .Config.Entrypoint}}' "$image")" = '[]' ]
out=$(docker run --rm "$image" sh -c 'secruna version && git --version && secruna-pr-base 2>&1 | head -1')
printf '%s\n' "$out"
printf '%s\n' "$out" | grep -F "secruna $version "
printf '%s\n' "$out" | grep '^git version '
printf '%s\n' "$out" | grep '^usage: secruna-pr-base '
docker run --rm "$image" sh -c '
    set -eu
    test "$(id -u)" -ne 0
    test -s /etc/ssl/certs/ca-certificates.crt
    code=0
    secruna-pr-base >/tmp/helper-usage 2>&1 || code=$?
    test "$code" -eq 2
'
docker run --rm "$image" secruna version
printf 'image smoke: %s linux/%s passed\n' "$image" "$arch"
