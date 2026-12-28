#!/usr/bin/env bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
#
# Usage: cask-check.sh CASK CHECKSUMS VERSION TAG
#
# Compares a rendered Homebrew cask, byte by byte, with secruna.rb.tmpl filled from checksums.txt.
# A cask is Ruby code that Homebrew runs, and secruna.rb has no signature of its own: the caller
# verifies the signature of checksums.txt first. Exit 0: equal. Exit 1: refused. Exit 2: usage.
# When GoReleaser or .goreleaser.yaml changes the cask, change the template with it.
set -euo pipefail
export LC_ALL=C

if [ "$#" -ne 4 ]; then
  echo "usage: cask-check.sh CASK CHECKSUMS VERSION TAG" >&2
  exit 2
fi
cask=$1 sums=$2 version=$3 tag=$4

if ! [[ "$version" =~ ^[0-9][0-9A-Za-z.+-]*$ && "$tag" =~ ^v[0-9][0-9A-Za-z.+-]*$ ]]; then
  echo "cask-check: not a version and a tag: '$version', '$tag'" >&2
  exit 2
fi

expected=$(cat "$(dirname "${BASH_SOURCE[0]}")/secruna.rb.tmpl")
expected=${expected//@VERSION@/$version}
# GoReleaser writes the version as #{version} wherever it occurs in a URL: in a release the tag
# v<version> becomes v#{version}; a snapshot version does not occur in the tag, which stays.
tag_form=$tag
if [ "$tag" = "v$version" ]; then
  tag_form='v#{version}'
fi
expected=${expected//@TAG@/$tag_form}
for target in darwin_amd64 darwin_arm64 linux_amd64 linux_arm64; do
  sum=$(awk -v name="secruna_${version}_$target.tar.gz" '$2 == name { print $1 }' "$sums")
  if ! [[ "$sum" =~ ^[0-9a-f]{64}$ ]]; then
    echo "cask-check: checksums.txt does not list secruna_${version}_$target.tar.gz exactly once" >&2
    exit 1
  fi
  expected=${expected//@SHA256_$target@/$sum}
done

want=$(mktemp "${TMPDIR:-/tmp}/cask-check.XXXXXXXX")
trap 'rm -f "$want"' EXIT
printf '%s\n' "$expected" > "$want"
if ! diff -u "$want" "$cask"; then
  echo "cask-check: the cask is not the one that the template and checksums.txt give" >&2
  exit 1
fi
echo "cask-check: the cask of $version equals the template filled from checksums.txt"
