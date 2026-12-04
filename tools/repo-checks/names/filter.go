// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !sabotage_denylist_empty

package names

// active returns the terms that the scan uses. The sabotage twin of this file
// returns none (design notes, private: sdl §2.2).
func active(terms []Term) []Term {
	return terms
}
