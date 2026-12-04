// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package apply

import "io/fs"

// fileOwner cannot read the owner where it is an ACL (Windows): the system-scope checks of remove refuse (fail
// closed) until the Administrators/SYSTEM ACL check exists.
func fileOwner(fs.FileInfo) (int, bool) { return 0, false }
