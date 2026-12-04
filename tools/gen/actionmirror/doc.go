// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command actionmirror builds the tree that the release workflow publishes as
// the repository of the GitHub Action: a copy of integrations/scan-action whose
// checksums.txt holds the SHA-256 lines of one release, taken from that
// release's checksums.txt only after its cosign signature verified, and whose
// action.yml refers to every action by commit. Outside a dry run it commits
// the tree to the action repository, creates the version tag once and moves
// the major tag. Exit codes: 0 done, 1 refused, 2 usage.
// Design notes (private): tech-stack §8, SDL §5.5, scan-engine §10.1.
package main
