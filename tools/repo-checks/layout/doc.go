// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package layout is the repository layout check: every directory of the
// documented layout (manifest.txt) exists and has a README, every such README
// except that of docs/ has one licence row naming Apache-2.0, the licence of
// every path of this repository, and every Go package has a doc.go and at
// least one test.
//
// docs/ is exempt from the licence row because ADR 0010 gives it no licence;
// the exemption stays until a licence for docs/ is decided.
//
// It checks the shape of the tree only. The import-graph rules are the
// structure check (tools/repo-checks/structure).
//
// Design: ADR 0010 (licence classes); the layout and convention 8 of the
// design notes (private).
package layout
