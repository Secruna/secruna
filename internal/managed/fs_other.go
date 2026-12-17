// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package managed

// systemFS is nil where the managed configuration is not a file (Windows reads the registry): a file source there is
// untrusted.
func systemFS() FS { return nil }
