// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package licences checks the output of "pnpm licenses list --json" against
// the licence allow-list. The Go modules are checked by go-licenses, driven
// from the Makefile with the same allow-list file.
//
// The allow-list has two scopes. "shipped" is the table of
// design notes, private: tech-stack §2.6: what may be linked into or distributed
// with a deliverable. "tools" is wider: licences accepted for build and test
// tools that are neither linked nor distributed.
//
// Design: design notes, private: tech-stack §2.6; design notes, private: sdl §2.1
// (gate G11) and §4; requirement SEC-128.
package licences
