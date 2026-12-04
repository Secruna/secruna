// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package ownerids is the owner-identifier check: it fails when a file, a
// file name or a commit contains an entry of the owner's private list of
// identifiers (absolute home-directory paths, private project and tool names,
// the company number), and it fails closed when the list is missing, empty or
// too short.
//
// It has the matching, fail-closed and output rules of the names check
// (package names): the list never enters the repository, and on a match the
// check prints the place and the ordinal of the entry, never the entry, the
// matched text or the line.
//
// Design: design notes, private: sdl §2.4 (owner-identifier check before the
// visibility switch); design notes, private: tech-stack §3.2 (row docs/);
// requirement NFR-0.8.
package ownerids
