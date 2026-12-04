// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package vulns applies the vulnerability policy of gate G8 to an osv-scanner
// report over a lock file: a critical or high advisory fails the gate; an
// advisory of lower severity is printed on every run and does not fail it; an
// advisory whose severity cannot be read fails it.
//
// Go code is not judged here: govulncheck fails on a reachable vulnerability
// of any severity.
//
// Design: design notes, private: sdl §2.1 (gate G8: "a critical or high advisory in
// any shipped dependency") and §4 (vulnerability response targets).
package vulns
