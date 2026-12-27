#!/bin/bash
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
# Local preparation only. Catalogue publication is a separate step.
set -euo pipefail
[ "$#" -eq 3 ] || exit 2
system=$1
tree=$(cd "$2" && pwd)
mode=$3
case "$system" in gitlab|azure|bitbucket|circleci) ;; *) exit 2 ;; esac
case "$mode" in
  public)
    if [ "${RELEASE_MODE:-}" != public ]; then
      echo 'ciwrappers: public packaging requires RELEASE_MODE=public' >&2
      exit 2
    fi
    if [ -e "$tree/SNAPSHOT-ONLY.txt" ]; then
      echo 'ciwrappers: snapshot tree cannot be packaged in public mode' >&2
      exit 2
    fi
    ;;
  snapshot)
    if [ ! -f "$tree/SNAPSHOT-ONLY.txt" ] || [ -z "${SNAPSHOT_SIGNING_KEY:-}" ] || [ -z "${SNAPSHOT_VERIFICATION_KEY:-}" ]; then
      echo 'ciwrappers: snapshot packaging requires a marked tree and signing keys' >&2
      exit 2
    fi
    ;;
  *) echo 'ciwrappers: unknown packaging mode' >&2; exit 2 ;;
esac
version=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$tree/ciwrappers.json")
image=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["image"])' "$tree/ciwrappers.json")
mkdir -p "$tree/packages"
if [ "$mode" = snapshot ]; then cp "$tree/SNAPSHOT-ONLY.txt" "$tree/packages/"; fi
# The image is signed by the reusable signing workflow, called at the tag of this version. The
# packages below are signed by the job that runs this script: their identity is release.yml.
image_signer='^https://github\.com/Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$'
# This job signs the packages with its own identity: the tag on a push, main on a channels-only dispatch.
signer_ref=${WRAPPER_SIGNER_REF:-refs/tags/v$version}
case "$signer_ref" in "refs/tags/v$version"|refs/heads/main) ;; *) echo 'ciwrappers: unexpected signer ref' >&2; exit 2 ;; esac
signer="https://github.com/Secruna/secruna/.github/workflows/release.yml@$signer_ref"
issuer=https://token.actions.githubusercontent.com
if [ "$system" != azure ]; then
  if [ "$mode" = public ]; then
    bin/cosign verify --certificate-identity-regexp "$image_signer" --certificate-github-workflow-repository Secruna/secruna \
      --certificate-github-workflow-ref "refs/tags/v$version" --certificate-oidc-issuer "$issuer" "$image" >/dev/null
    bin/cosign verify-attestation --type spdxjson --certificate-identity-regexp "$image_signer" --certificate-github-workflow-repository Secruna/secruna \
      --certificate-github-workflow-ref "refs/tags/v$version" --certificate-oidc-issuer "$issuer" "$image" >/dev/null
    docker pull "$image"
  else
    # Rehearsals require an already loaded image; no registry or log publication.
    docker image inspect "$image" >/dev/null
  fi
fi
case "$system" in
  gitlab)
    bash integrations/ci/test/gitlab_component_test.sh container "$image"
    tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C "$tree/gitlab-component" -cf - . | gzip -n > "$tree/packages/gitlab.tar.gz"
    ;;
  circleci)
    bash integrations/ci/test/circleci_orb_test.sh container "$image"
    # The pinned CLI packs the same sources; the offline pack must have the same content.
    sh integrations/circleci-orb/tool.sh pack "$tree/circleci-orb/src" > "$tree/orb-cli.yml"
    tools/go run ./tools/gen/ciwrappers --dry-run --out "$tree" --compare-orb "$tree/orb-cli.yml"
    cp "$tree/circleci-orb/orb.yml" "$tree/packages/orb.yml"
    ;;
  azure)
    # The existing lock pins tfx and the task library. Install only before packaging;
    # package.cjs includes production edges without their install scripts.
    (cd "$tree/azure-devops" && corepack pnpm install --frozen-lockfile --ignore-scripts)
    node "$tree/azure-devops/package.cjs" "$tree/azure-extension" "$tree/azure-devops/release.json"
    (cd "$tree/azure-extension" && "$tree/azure-devops/node_modules/.bin/tfx" extension create \
      --manifest-globs vss-extension.json --output-path "$tree/packages/azure.vsix")
    ;;
  bitbucket)
    for arch in amd64 arm64; do
      context="$tree/pipe-$arch"
      mkdir -p "$context/integrations/bitbucket-pipe"
      cp "$tree/bitbucket-pipe/pipe.sh" "$context/integrations/bitbucket-pipe/pipe.sh"
      CGO_ENABLED=0 GOOS=linux GOARCH=$arch tools/go build -trimpath -o "$context/secruna-bitbucket" ./integrations/bitbucket-pipe
      tag="secruna-wrapper-rehearsal:$version-$arch"
      # The Dockerfile has no RUN step: no emulation, but the base must be of this architecture.
      # The classic image store keeps one image per digest reference and refuses to overwrite it
      # with another architecture: untag it first (built images keep their layers); the pull checks.
      if [ "$mode" = public ]; then
        docker image rm "$image" >/dev/null 2>&1 || :
        docker pull --platform "linux/$arch" "$image"
      fi
      docker build --network=none --pull=false --platform "linux/$arch" -f "$tree/bitbucket-pipe/Dockerfile" -t "$tag" "$context"
      if [ "$(docker image inspect --format '{{.Architecture}}' "$tag")" != "$arch" ]; then
        echo "ciwrappers: pipe image is not linux/$arch" >&2
        exit 2
      fi
      if [ "$arch" = amd64 ]; then sh integrations/ci/test/bitbucket_pipe_test.sh container "$tag"; fi
      archive="$tree/packages/pipe-$arch.tar"
      docker save --output "$archive" "$tag"
      bin/syft scan "docker-archive:$archive" --output "spdx-json=$archive.spdx.json"
      if [ "$mode" = public ]; then
        bin/cosign sign-blob --yes --bundle "$archive.sigstore.json" "$archive"
        bin/cosign verify-blob --bundle "$archive.sigstore.json" --certificate-identity "$signer" --certificate-oidc-issuer "$issuer" "$archive"
      else
        bin/cosign sign-blob --yes --key "$SNAPSHOT_SIGNING_KEY" --tlog-upload=false --use-signing-config=false --new-bundle-format=false --output-signature "$archive.sig" "$archive"
        bin/cosign verify-blob --key "$SNAPSHOT_VERIFICATION_KEY" --signature "$archive.sig" --insecure-ignore-tlog=true "$archive"
      fi
    done
    cp "$tree/bitbucket-pipe/pipe.yml" "$tree/packages/pipe.yml"
    ;;
esac
# Sign the package index for every system, using the same explicit trust policy.
(cd "$tree/packages" && find . -maxdepth 1 -type f ! -name 'packages.*' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > packages.sha256)
if [ "$mode" = public ]; then
  bin/cosign sign-blob --yes --bundle "$tree/packages/packages.sigstore.json" "$tree/packages/packages.sha256"
  bin/cosign verify-blob --bundle "$tree/packages/packages.sigstore.json" --certificate-identity "$signer" --certificate-oidc-issuer "$issuer" "$tree/packages/packages.sha256"
else
  bin/cosign sign-blob --yes --key "$SNAPSHOT_SIGNING_KEY" --tlog-upload=false --use-signing-config=false --new-bundle-format=false --output-signature "$tree/packages/packages.sig" "$tree/packages/packages.sha256"
  bin/cosign verify-blob --key "$SNAPSHOT_VERIFICATION_KEY" --signature "$tree/packages/packages.sig" --insecure-ignore-tlog=true "$tree/packages/packages.sha256"
fi
printf '%s package prepared locally; no catalogue publication\n' "$system"
