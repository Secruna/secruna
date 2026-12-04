// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build race

package eventlog

// Race instrumentation is for correctness checks, not lock latency measurements.
const enforceLockHoldBudget = false
