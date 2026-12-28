// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package hook

import "io/fs"

// judgeHome does not read the access control list that takes the place of
// owner and mode on Windows: any directory is accepted there.
func judgeHome(_, _ fs.FileInfo, _ bool, _ int) homeTrust { return homePrivate }
