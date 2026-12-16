// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package frameworks is the release gate of evidence framework mappings
// (secruna.framework/v1 files laid out as <key>/<version>.yaml) and the
// structure rule that one generator serves every framework.
//
// The gate fails when a released mapping has no reviewer, when the reviewer
// is the mapping author, when the licence note is missing, when a mapping that
// was released in the base revision was edited or removed instead of
// versioned, when a forbidden word occurs in a mapping or claims file, when a
// mapping cannot be read, when its path does not match its key and version,
// and when a framework key appears in a string literal of Go code under the
// directories given with -code. What it cannot read is not a pass.
//
// Usage: frameworks -mappings DIR -base DIR [-code DIR]... where -base holds
// the mapping directory as of the base revision.
//
// Design notes (private): evidence §3, §10, §12; NFR-6.2.
package frameworks
