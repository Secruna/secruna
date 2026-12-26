// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package gitindex is responsible for the following (tech-stack,
// repository layout).
//
// Git index reader: tracked and untracked state without running git.
//
// Load locates the git directory of a work tree (a .git directory or the
// gitdir: line of a .git file), reads extensions.objectformat from the
// config, and Parse reads <git-dir>/index of version 2, 3 or 4 with SHA-1 or
// SHA-256 object names: at most 64 MiB, DIRC signature, trailing checksum,
// extended flags and the prefix-compressed paths of version 4. The result is
// the sorted set of tracked paths with object id and mode, and git_tracked
// is true, false or Unknown. A split index is merged with its shared index
// (<git-dir>/sharedindex.<hash>, delete and replace bitmaps), else it is
// git_index_unreadable; a sparse directory entry marks every path below it
// as tracked. An all-zero checksum (index.skipHash) is accepted, as in git; an
// unknown extension that git marks as required is git_index_unsupported.
// Synthesize writes a binary index from a fixture's tree.git-index.yaml for
// the rule test runner.
//
// Design notes (private): scan-engine §2.7 (steps 1 to 7), §13.1 rule 2.
package gitindex
