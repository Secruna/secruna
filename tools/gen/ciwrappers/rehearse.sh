#!/bin/bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
# Isolated snapshot rehearsal. Requires a prepared archive snapshot and CI image.
set -euo pipefail
[ "$#" -eq 4 ] || exit 2
release=$(cd "$1" && pwd)
tag=$2
image=$3
out=$4
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 2
[[ "$image" =~ ^ghcr\.io/secruna/secruna-ci@sha256:[0-9a-f]{64}$ ]] || exit 2
# Preload through the release-image preparation process. Do not fetch a mutable tag.
docker image inspect "$image" >/dev/null
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
export COSIGN_PASSWORD=''
export SNAPSHOT_SIGNING_KEY="$scratch/cosign.key"
export SNAPSHOT_VERIFICATION_KEY="$scratch/cosign.pub"
cp "$release/checksums.txt" "$scratch/checksums.txt"
(cd "$release" && sha256sum --check --strict checksums.txt)
jq -n --arg version "${tag#v}" --arg image "$image" '{version: $version, image: $image}' > "$scratch/ciwrappers.json"
bin/cosign generate-key-pair --output-key-prefix "$scratch/cosign"
for payload in checksums.txt ciwrappers.json; do
  bin/cosign sign-blob --yes --key "$SNAPSHOT_SIGNING_KEY" --tlog-upload=false --use-signing-config=false --new-bundle-format=false \
    --output-signature "$scratch/$payload.sig" "$scratch/$payload"
done
tools/go run ./tools/gen/ciwrappers --dry-run --release "$scratch" --tag "$tag" --out "$out" \
  --cosign bin/cosign --snapshot-key "$SNAPSHOT_VERIFICATION_KEY"
for system in gitlab azure bitbucket circleci; do
  bash tools/gen/ciwrappers/package.sh "$system" "$out" snapshot
done
printf 'SNAPSHOT REHEARSAL ONLY: four packages; no publication\n'
