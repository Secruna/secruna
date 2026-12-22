// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package permtest

import (
	"fmt"
	"os"
)

// denyListing sets mode 0300: search, no read.
func denyListing(dir string) (func() error, error) {
	if err := os.Chmod(dir, 0o300); err != nil { //nolint:gosec // G302: a directory of the test, searchable by its owner only
		return nil, fmt.Errorf("permtest: %w", err)
	}

	return func() error {
		if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: the mode a test directory had
			return fmt.Errorf("permtest: %w", err)
		}
		return nil
	}, nil
}
