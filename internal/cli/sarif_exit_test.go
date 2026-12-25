// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/sarif"
)

// TestSARIFExit maps the errors of sarif.Files to the exit codes of
// scan-engine §5.8 and §6.1: too many runs is a usage error (2) naming
// --sarif-split; a file over 10 MB after gzip is a write error (3), not an
// internal one, and suggests --sarif-split, or a narrower scan when the file
// is already a split one; any other error is internal (3).
// render calls it before any output is written, so nothing reaches stdout.
func TestSARIFExit(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		err      error
		code     int
		contains []string
		absent   string
	}{
		{"too many runs", sarif.ErrTooManyRuns, ExitUsage, []string{"--sarif-split"}, "internal error"},
		{"too large", sarif.ErrTooLarge, ExitInternal, []string{"cannot be written", "10 MB", "--sarif-split"}, "internal error"},
		{"wrapped too large", errors.Join(errors.New("x"), sarif.ErrTooLarge), ExitInternal, []string{"--sarif-split"}, "internal error"},
		{"split file too large", sarif.ErrUnitTooLarge, ExitInternal, []string{"cannot be written", "10 MB", "one unit", "--min-severity"}, "--sarif-split"},
		{"other", sarif.ErrPath, ExitInternal, []string{"internal error"}, "--sarif-split"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var stderr bytes.Buffer

			if got := sarifExit(&stderr, tc.err); got != tc.code {
				t.Errorf("exit code = %d, want %d", got, tc.code)
			}

			for _, s := range tc.contains {
				if !strings.Contains(stderr.String(), s) {
					t.Errorf("stderr %q does not contain %q", stderr.String(), s)
				}
			}

			if strings.Contains(stderr.String(), tc.absent) {
				t.Errorf("stderr %q contains %q", stderr.String(), tc.absent)
			}
		})
	}
}
