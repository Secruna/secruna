// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build sabotage_denylist_empty

package names

// active is the sabotage twin: the scan receives an empty list. The canary
// tests of this package must fail in a build with this tag; the Makefile
// target "negative-controls" proves that they do
// (design notes, private: sdl §2.2, row sabotage_denylist_empty).
func active([]Term) []Term {
	return nil
}
