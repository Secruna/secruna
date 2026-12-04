// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build updatevectors

package bundle

import (
	"os"
	"path/filepath"
	"testing"
)

// TestWriteConformanceVectors rewrites testdata/conformance/bundle-verify.jsonl from generateVectors:
//
//	tools/go test -tags updatevectors ./pkg/policy/bundle -run TestWriteConformanceVectors
func TestWriteConformanceVectors(t *testing.T) {
	path := filepath.Join(filepath.FromSlash(conformanceDir), conformanceFile)
	if err := os.WriteFile(path, encodeVectors(t, generateVectors(t)), 0o600); err != nil {
		t.Fatal(err)
	}
}
