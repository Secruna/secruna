// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package versions

// untrusted refuses every program where the write permissions of other
// users are not checked yet (Windows ACLs, scan-engine §1.3): fail
// closed, the version stays unknown.
func untrusted(string) string {
	return "the write permissions cannot be checked on this platform"
}
