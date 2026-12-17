// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package managed

// systemRegistry is nil outside Windows: a registry source there is untrusted.
func systemRegistry() Registry { return nil }
