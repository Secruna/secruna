// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build race

package eventlog

// raceBuild reports whether the race detector instruments the test binary, which distorts lock
// latency measurements.
const raceBuild = true
