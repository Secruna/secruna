// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package dep is a fixture of TestInitOrder: a package that declares init().
package dep

// Ready is set by init.
var Ready bool

func init() {
	Ready = true
}
