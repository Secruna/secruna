// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"io/fs"
	"testing"
)

// TestFilesHoldsTheBuiltinRules fails when a built-in rule file is not
// embedded at the root of Files.
func TestFilesHoldsTheBuiltinRules(t *testing.T) {
	t.Parallel()

	names, err := fs.Glob(Files, "SCN-*.yaml")
	if err != nil {
		t.Fatal(err)
	}

	found := false

	for _, n := range names {
		if n == "SCN-501.yaml" {
			found = true
		}
	}

	if !found {
		t.Fatalf("embedded files = %q, want SCN-501.yaml among them", names)
	}
}
