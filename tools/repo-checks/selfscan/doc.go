// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package selfscan guards the repository's own scan configuration
// .secruna/scan.yaml, which the CI job self-scan applies to `secruna scan .`:
// it may exclude only testdata/** and rules/*.tests/**, every suppression
// carries a reason and an expiry, and no other key that could hide a finding
// is allowed. The test TestRepositoryConfig runs the check over the committed
// file.
//
// Design: design notes, private: scan-engine §13.7 (self-scan) and §7.1
// (suppressions); requirements NFR-0.6 and FR-1.16.
package selfscan
