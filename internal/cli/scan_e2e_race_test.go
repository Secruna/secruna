// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build race

package cli_test

// Instrumented runs log timings but leave NFR enforcement to normal builds.
const scanE2ERaceEnabled = true
