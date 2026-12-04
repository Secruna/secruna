// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !sabotage_claims_wordlist_empty

package claims

// active returns the words that the scan uses. The sabotage twin of this file
// returns none (design notes, private: sdl §2.2).
func active(words []string) []string {
	return words
}
