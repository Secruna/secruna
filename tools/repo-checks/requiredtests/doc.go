// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package requiredtests is the required-tests manifest check (gate G15).
//
// The manifest testdata/required-tests.yaml lists the tests that verify a
// requirement. The check reads the output of "go test -json" and fails when a
// listed test did not pass: absent (deleted or renamed), skipped or failed. A
// manifest it cannot read, or an empty one, is "could not run", never a pass.
//
// Design: design notes, private: sdl §2.1 (gate G15).
package requiredtests
