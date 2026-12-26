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
# A CI runner owns the checkout, not the image's user. Git must refuse it without the trust
# line of the recipes, and the helper must work with it on a checkout it cannot write.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
chmod 755 "$work"
(
    umask 022
    git init --quiet --template= "$work/repo"
    cd "$work/repo"
    mkdir .secruna
    printf 'version: 1\n' > .secruna/scan.yaml
    git add .
    git -c user.name=Alice -c user.email=alice@example.com -c commit.gpgsign=false commit --quiet -m base
)
base=$(git -C "$work/repo" rev-parse HEAD)
# shellcheck disable=SC2016 # expanded by the shell of the image
docker run --rm --network none -v "$work/repo:/repo:ro" -w /repo "$image" sh -c '
    set -eu
    base=$1
    code=0
    secruna-pr-base "$base" /tmp/untrusted || code=$?
    test "$code" -eq 2
    test ! -e /tmp/untrusted
    export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0=/repo
    secruna-pr-base "$base" /tmp/base
    grep -F "\"base\":\"$base\"" /tmp/base/.secruna-pr-base
    cmp .secruna/scan.yaml /tmp/base/.secruna/scan.yaml
    # A base commit that is absent and cannot be fetched is refused.
    absent=$(printf "%s" "$base" | tr 0-9a-f 1-9a-f0)
    code=0
    secruna-pr-base "$absent" /tmp/absent || code=$?
    test "$code" -eq 2
    test ! -e /tmp/absent
' sh "$base"
docker run --rm "$image" secruna version
printf 'image smoke: %s linux/%s passed\n' "$image" "$arch"
