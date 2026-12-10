// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package typst_test

import (
	"io/fs"
	"testing"

	"github.com/secruna/secruna/internal/scan/report/typst"
)

// TestFiles: the embedded template has main.typ at the root and its sections below sections/.
func TestFiles(t *testing.T) {
	t.Parallel()

	if _, err := fs.Stat(typst.Files(), "main.typ"); err != nil {
		t.Errorf("main.typ: %v", err)
	}

	if sections, err := fs.Glob(typst.Files(), "sections/*.typ"); err != nil || len(sections) == 0 {
		t.Errorf("sections: %v, %v; want at least one file", sections, err)
	}
}
