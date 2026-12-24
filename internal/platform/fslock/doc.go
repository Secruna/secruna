// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package fslock is responsible for the following (tech-stack, repository
// layout).
//
// Operating-system differences: file locks.
//
// Status: the exclusive advisory lock of guard-runtime §8.5 step 2, with flock on macOS and Linux
// and LockFileEx on Windows.
//
// Design notes (private): tech-stack §3.1; guard-runtime §8.
package fslock
