// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package permtest takes the listing permission away from a test directory
// in the form the operating system has: mode bits on POSIX systems, a deny
// entry in the DACL on Windows, which keeps no mode bits. It starts no
// process. It is imported only by tests, so that the tests of
// internal/scan/discover keep their rule of importing neither os/exec nor
// syscall.
//
// Design notes (private): scan-engine §2.3.
package permtest
