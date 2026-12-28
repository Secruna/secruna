// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package eventlog

// openNoAtime is empty: only Linux has the flag.
const openNoAtime = 0

// yieldCPU does nothing: the lock hold was measured and tuned on Linux only.
func yieldCPU() {}
