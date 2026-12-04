// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !release

package rules_test

// releaseGate is off in a development build: pending rows are reported, not
// failed (see catalogue_release_test.go).
const releaseGate = false
