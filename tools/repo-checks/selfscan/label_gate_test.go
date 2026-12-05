// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build selfscanlabel

package selfscan

import (
	"os"
	"path/filepath"
	"testing"
)

// TestUnlabelledConfigHasNoSuppression is the label gate of the CI job
// self-scan: the job runs it, with the build tag selfscanlabel, only for a
// pull request that changes .secruna/scan.yaml without the label
// gate-change-reviewed. The decision comes from the parsed file, so flow
// style or an alias cannot hide a suppression.
func TestUnlabelledConfigHasNoSuppression(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", ".secruna", "scan.yaml"))
	if err != nil {
		t.Fatalf("read the repository scan configuration: %v", err)
	}

	if HasSuppression(data) {
		t.Error(".secruna/scan.yaml changes and holds a suppression; the label gate-change-reviewed is required")
	}
}
