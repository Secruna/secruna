// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command repo-checks runs the repository's own gates. Every check fails
// closed: a check that cannot run exits with a non-zero code, never with 0.
//
// Usage: go run ./tools/repo-checks <check> [flags]
//
// Design: design notes, private: tech-stack §3.2 and §3.3;
// design notes, private: sdl §2.
package main
