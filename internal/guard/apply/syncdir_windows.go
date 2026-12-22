// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package apply

// syncDir does nothing on Windows: FlushFileBuffers on a directory handle opened by os.Open is refused
// ("Access is denied"), and the rename of atomicWrite (MoveFileEx with MOVEFILE_REPLACE_EXISTING) is
// recorded by NTFS in its own journal (guard-runtime §16).
func syncDir(string) error { return nil }
