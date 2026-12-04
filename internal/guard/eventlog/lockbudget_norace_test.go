// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !race

package eventlog

// Non-race runs, including benchlock builds, enforce the unchanged 5 ms p99 bound.
const enforceLockHoldBudget = true
