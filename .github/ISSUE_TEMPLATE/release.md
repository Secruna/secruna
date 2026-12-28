---
name: Release of secruna
about: One issue per release of the secruna binary
title: "Release vX.Y.Z"
labels: release
---

<!--
Asserted: a job of release.yml, or of the signing workflow it calls (build-sign.yml), stops the
release when the item does not hold; tick it with the link to the passing run.
By hand: no job of the release asserts the item; tick it with a dated note, a link or an attached file.
-->

Tag: `vX.Y.Z` · Release commit: `<40-character hash>` · Release workflow run: <link>

## By hand, before the tag

- [ ] Every required check is green on `main` at the release commit.
- [ ] No open issue labelled `security` with severity critical or high.
- [ ] `PRIVACY.md` matches the hosts that the traced egress run records; a new uploaded field has a privacy note in the changelog.
- [ ] The texts that state limits are unchanged, or changed with a changelog entry.
- [ ] The changelog names the fixed vulnerabilities, or says that there are none; their advisories are drafted.
- [ ] Guard: `tools/go run ./tools/gen/compat check` passes (a compatibility run within 14 days), and the hook latency was measured on the reference machine.
- [ ] The repository settings were compared with the reviewed ones within the last 7 days, and the accounts with access within the last quarter.

## Asserted by the release workflow (link the run)

- [ ] `CHANGELOG.md` has the dated section of the version (job `changelog`).
- [ ] `secruna scan` of the release commit has no finding at low or above (job `self-scan`).
- [ ] Every required test ran and passed (job `required-tests`).
- [ ] Every public claim has its evidence (job `claims`).
- [ ] The macOS and Windows tests passed on the release commit (job `platforms`).
- [ ] The SARIF upload test passed on `main` within the last 7 days (job `sarif-fresh`).
- [ ] A snapshot build of the release commit passes the checks of the five binaries: no test key, no test switch, `-trimpath`, the pinned feed (job `binaries`).
- [ ] The latest run of `security.yml` on `main` for the release commit succeeded: vulnerabilities, licences, secrets, dependencies (job `security-gates`).
- [ ] The tag is signed by an allowed signer and its commit is on `main` (job `tag`).
- [ ] The independent rebuild gives the same unsigned binaries (job `rebuild`).
- [ ] Both darwin binaries were signed and notarised, each archive has an SBOM, and the signature and the checksums were verified before the draft (job `release`).
- [ ] Public mode: the build provenance of each archive was verified (job `release`).

## By hand, on the draft

- [ ] The draft holds five archives, one `*.spdx.json` per archive, `checksums.txt` and its signature (`checksums.txt.sigstore.json` in public mode, `checksums.txt.sig` in private mode).
- [ ] The verification commands of the README pass on the downloaded files of the draft (private mode: verification with the release key); output attached.
- [ ] A darwin binary with the quarantine flag of a browser download starts on a Mac; output of `spctl --assess` attached.
- [ ] `install-matrix.yml` passed on this version.
- [ ] After `secruna guard apply`, `secruna guard doctor` reports no failure and no script or shim on a fresh installation from the release archive; output attached.
- [ ] The owner published the draft.

## Public mode, after the draft is published

- [ ] The npm packages carry no install script and were published (job `npm-publish`).
- [ ] The cask names only archives of `checksums.txt` and was committed to the tap (job `cask-publish`; not for a pre-release).
- [ ] After `secruna guard apply`, `secruna guard doctor` reports no failure on a fresh installation from npm; output attached. It warns there, because the registered binary is a file of an npm package: check that the registration names that native binary and not the launcher `secruna.js`.
- [ ] After `secruna guard apply`, `secruna guard doctor` reports no failure and no script or shim on a fresh installation from Homebrew (not for a pre-release); output attached.
- [ ] The Action was mirrored (job `action-mirror`; not for a pre-release).
