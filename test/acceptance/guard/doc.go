// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package guard holds the Guard acceptance suite for PRD §11.4 criteria 2, 3, 7 and 8: the
// built secruna binary runs the payload corpus of Claude Code, the Cursor CLI and Codex
// (testdata/payloads) through "secruna guard hook" and is checked through "guard log",
// "guard status" and "guard explain". The suite has no non-test code; this file names the
// package for the layout check.
package guard
