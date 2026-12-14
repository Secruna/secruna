// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package changelog validates Keep a Changelog headings, entries, dates and links,
// checks tags against dated sections, and cuts Unreleased into a new release.
// Versions descend strictly; dates do not increase; prereleases use their base
// version's section. Design: design notes, private: sdl §5; NFR-0.6.
package changelog
