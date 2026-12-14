// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package changelog is the check "changelog": the format of a changelog in the
// form of Keep a Changelog 1.1.0, the release check that refuses a tag whose
// changelog has no dated section with an entry for its version, and the cut
// that moves the entries under "Unreleased" into a dated section.
//
// Format: the first level-2 heading is "## [Unreleased]"; every other one is
// "## [X.Y.Z] - YYYY-MM-DD", versions strictly descending and dates not
// increasing; every released section has at least one entry ("- " line); the
// link definitions at the bottom name "[Unreleased]" and every version.
//
// Release check (-tag): the tag is <prefix>X.Y.Z or <prefix>X.Y.Z-<pre-release>;
// a release candidate needs the section of the version it precedes, because
// the release procedure cuts the changelog before the first candidate.
//
// Design: design notes, private: sdl §5 (release checklist); requirement NFR-0.6.
package changelog
