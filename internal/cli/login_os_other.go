// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package cli

// windowsVersion has no answer on other systems.
func windowsVersion() []byte { return nil }
