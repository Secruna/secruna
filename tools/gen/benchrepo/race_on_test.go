// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build race

package main

// raceEnabled reports whether the race detector instruments the test binary. An instrumented scan on a busy machine
// can spend the wall-time budget of a parse on a sound file.
const raceEnabled = true
