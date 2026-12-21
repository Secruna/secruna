# Release rehearsal: the signer is the reusable workflow

Status: **run on v0.1.6**, evidence in [`v0.1.6.txt`](v0.1.6.txt). The commands below ran on the files of the
published release v0.1.6 (releases v0.1.2 to v0.1.6 went through the same workflow), not on a pre-release draft:
every check passed and every negative check was refused. The file also holds the tag checks of the job `tag`
(an unsigned, a lightweight and a foreign-signed tag are refused) and the macOS Gatekeeper check. The install
matrix last passed on the release-0.1.2 rehearsal branch:
https://github.com/Secruna/secruna/actions/runs/48967179487

The rehearsal shows, on the files of a pre-release, that the certificate identity of the release signature is the
reusable workflow `Secruna/release-workflows/.github/workflows/build-sign.yml` and not `release.yml` of this
repository, and that the build-provenance attestation names the same workflow. Its output is the evidence behind
the row `CLM-release-signature-verification` of `docs/claims.md`; until it is saved here, that row is backed by the
structure of the two workflow files only.

## Before the tag

1. The tree `tools/release-workflows/` is copied to the root of `Secruna/release-workflows`, with `actions/attest`
   pinned at a reviewed commit, and `secruna/secruna` may call its workflows.
2. The job `build-sign` of `.github/workflows/release.yml` pins the commit of that copy.
3. `RELEASE_MODE` is `public` in the repository and in the environment `release`: a private release carries a key
   signature and no certificate, so it cannot show the identity. A public rehearsal pushes both images to the
   registry and writes public transparency-log entries, which stay after the draft is deleted.
4. `make workflows` passes on the release commit.

## Commands

Push a signed pre-release tag (`vX.Y.Z-rc.N`), approve the environment `release` for the jobs `tag` and `release`,
and wait for the draft. Do not publish the draft and reject the approvals of the channel jobs. Then, with
`cosign`, the GitHub CLI and `jq`, in an empty directory:

```sh
TAG=vX.Y.Z-rc.N            # the tag that was pushed, typed by hand
ARCHIVE=secruna_${TAG#v}_linux_amd64.tar.gz
NEW='^https://github\.com/Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$'
OLD='^https://github\.com/Secruna/secruna/\.github/workflows/release\.yml@refs/tags/'
ISSUER=https://token.actions.githubusercontent.com

gh release download "$TAG" -R Secruna/secruna \
  --pattern checksums.txt --pattern checksums.txt.sigstore.json --pattern "$ARCHIVE"

# 1. The published command: must print "Verified OK".
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp "$NEW" \
  --certificate-github-workflow-repository Secruna/secruna \
  --certificate-oidc-issuer "$ISSUER" checksums.txt

# 2. The same, bound to the tag as the generators bind it: must print "Verified OK".
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp "$NEW" \
  --certificate-github-workflow-repository Secruna/secruna \
  --certificate-github-workflow-ref "refs/tags/$TAG" \
  --certificate-oidc-issuer "$ISSUER" checksums.txt

# 3. The identity of release.yml: must FAIL (exit code other than 0).
if cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp "$OLD" --certificate-oidc-issuer "$ISSUER" checksums.txt; then
  echo "FAIL: the identity of release.yml was accepted"; exit 1
else
  echo "refused, as required: the identity of release.yml"
fi

# 4. Another calling repository: must FAIL.
if cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp "$NEW" --certificate-github-workflow-repository secruna/other \
  --certificate-oidc-issuer "$ISSUER" checksums.txt; then
  echo "FAIL: another calling repository was accepted"; exit 1
else
  echo "refused, as required: another calling repository"
fi

# 5. The identity in the certificate, for the record (the commit must be the one release.yml pins).
jq -r '.verificationMaterial.certificate.rawBytes' checksums.txt.sigstore.json | base64 -d |
  openssl x509 -inform der -noout -ext subjectAltName

# 6. The archive is the one that checksums.txt lists.
sha256sum --check --strict --ignore-missing checksums.txt

# 7. The build-provenance attestation: must exit 0.
gh attestation verify "$ARCHIVE" -R Secruna/secruna \
  --signer-workflow Secruna/release-workflows/.github/workflows/build-sign.yml

# 8. The attestation is not one of release.yml: must FAIL.
if gh attestation verify "$ARCHIVE" -R Secruna/secruna \
  --signer-workflow Secruna/secruna/.github/workflows/release.yml; then
  echo "FAIL: an attestation signed by release.yml was accepted"; exit 1
else
  echo "refused, as required: release.yml as the signer of the attestation"
fi
```

## Saving the evidence

Save the whole terminal output as `docs/claims-evidence/release-rehearsal/<tag>.txt`, with the tag, the date, the
URL of the workflow run and the commit that `release.yml` pinned in its first lines. The file must not contain a
token. Then replace the status line at the top of this file with the name of that file. Delete the draft and the
tag afterwards; the images and the transparency-log entries remain.

If a step of the workflow fails before the draft exists, save the failing step's log lines instead and leave the
status as "not run": a rehearsal that did not finish is not evidence.
