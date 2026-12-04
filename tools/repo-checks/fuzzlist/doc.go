// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package fuzzlist is the check that every fuzz target is scheduled (gate G7,
// SEC-4): it lists the Fuzz functions of the *_test.go files that
// build on Linux, macOS or Windows and fails when one is not named by the matrix of
// .github/workflows/fuzz-nightly.yml, when a matrix entry of that workflow or
// of the job fuzz-smoke of ci.yml names a function that does not exist (go test
// -fuzz that matches nothing passes), and when fuzz-smoke does not name a
// target of Smoke. Nightly runners must match the source build constraints.
// Fuzz functions outside the supported build contexts fail closed. No fuzz function, a missing or unparsable workflow, an
// empty matrix or an unparsable Go file exit with code 2.
//
// Design: design notes, private: scan-engine §13.4; design notes, private: sdl §2.1.
package fuzzlist
