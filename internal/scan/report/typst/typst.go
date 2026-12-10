// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package typst

import (
	"embed"
	"io/fs"
)

//go:embed main.typ sections/*.typ
var templates embed.FS

// Files returns the embedded template files, main.typ at the root.
func Files() fs.FS { return templates }
