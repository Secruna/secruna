// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command actionmirror builds the tree that the release workflow publishes as
// the repository of the GitHub Action: a copy of integrations/scan-action whose
// checksums.txt holds the SHA-256 lines of one release, taken from that
// release's checksums.txt only after its cosign signature verified, whose
// inputs.version.default matches the release version, and whose action.yml
// refers to every action by a reviewed commit from the pins file or --pin
// (never resolved live over the network). With --publish-tree it verifies an
// already-tested mirror directory byte-for-byte against the verified inputs
// before committing it to the action repository, creating the version tag once
// and moving the major tag. Exit codes: 0 done, 1 refused, 2 usage.
// Design notes (private): tech-stack §8, SDL §5.5, scan-engine §10.1.
package main
