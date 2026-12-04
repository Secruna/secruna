// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package negctl runs the negative controls: for every sabotage build tag it
// runs the named tests in a build with that tag, and each named test must
// FAIL. A named test that passes, is skipped or does not run means that the
// test does not detect the removal of the control.
//
// A build that does not compile under the tag is not a detection: the check
// reads the per-test results of "go test -json", never the exit code alone.
//
// Design: design notes, private: sdl §2.2 and §2.1 (gate G16).
package negctl
