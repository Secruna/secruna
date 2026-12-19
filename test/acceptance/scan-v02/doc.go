// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package scanv02 holds the Scan v0.2 acceptance suite for PRD §10.3 criteria 2 to 5: MCP tool
// introspection and the pin file (criterion 2), the starter Guard policy of --emit-policy
// (criterion 3), the PDF assessment report of a multi-repository scan (criterion 4) and the same
// suite on Linux, macOS and Windows (criterion 5). It runs the secruna binary it builds wherever
// a command exists. The suite has no non-test code; this file names the package for the layout
// check.
package scanv02
