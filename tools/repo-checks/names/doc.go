// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package names is the names deny-list check: it fails when a file, a file
// name or a commit contains a term of the private deny-list, and it fails
// closed when the list is missing, empty or too short.
//
// The list never enters the repository. On a match the check prints the
// place and the ordinal of the term in the list, never the term, the matched
// text or the line.
//
// Design: design notes, private: sdl §2.1 (gate
// G12) and §2.2 (negative control sabotage_denylist_empty); requirements
// NFR-0.8 and SEC-131.
package names
