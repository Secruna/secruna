// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import "embed"

// Files holds the built-in rule files SCN-nnn.yaml at its root. They are
// parsed and validated by internal/scan/rules, never here.
//
//go:embed SCN-*.yaml
var Files embed.FS

// Data holds the built-in data lists data/<name>.yaml (scan-engine
// §4.11). They are parsed and validated by internal/scan/rules, never here.
//
//go:embed data/*.yaml
var Data embed.FS
