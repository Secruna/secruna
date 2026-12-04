// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !darwin && !windows

package keychain

import "testing"

// TestFallbackDefaultBackend is acceptance criterion 1 as a Linux runner without a Secret Service sees it: the
// options name no store, so Store, Load and Delete use the store of this platform and fall back to the file.
func TestFallbackDefaultBackend(t *testing.T) {
	t.Parallel()
	checkFallback(t, nil, false)
}
