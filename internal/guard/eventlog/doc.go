// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package eventlog is responsible for the following (tech-stack,
// repository layout).
//
// Local event log: append with lock, rotation, retention.
//
// Status: append, recovery, retention and verification of §8.5 to §8.8, and the reading for the
// upload (§14.4.1). The upload-pending rule of retention (§8.7 step 4) is not implemented.
//
// Design notes (private): guard-runtime §8.
package eventlog
