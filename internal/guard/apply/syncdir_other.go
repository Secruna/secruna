// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package apply

import "os"

// syncDir fsyncs dir, so that a rename into it survives a crash (atomicWrite).
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: the directory of a designed path.
	if err != nil {
		return err
	}
	return firstErr(d.Sync(), d.Close())
}
