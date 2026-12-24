// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package installmatrix rehearses .github/workflows/install-matrix.yml (NFR-0.4, NFR-0.3)
// without a runner: it runs the workflow's own scripts with doubles for the network, root and
// the clock. The suite has no non-test code; this file names the package for the layout check.
package installmatrix
