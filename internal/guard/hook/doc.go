// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package hook is the hook entry point of the secruna binary: read payload,
// adapt, classify, evaluate, respond, log.
//
// Implemented so far (guard-runtime §2.1, §9.1): the fast
// path that cmd/secruna dispatches to before the root command exists. Main sets
// the memory limit and the collector percentage, parses exactly --client,
// --event and --home, arms a watchdog with the 2,000 ms local deadline, and
// delivers one answer through an output mutex shared with the watchdog. A panic
// becomes failure kind evaluator_panic.
//
// Not implemented: the pipeline of §2.2 (a valid registration fails closed) and
// the failure rule of §9 (every failure kind fails closed with exit code 2,
// whatever the mode).
//
// No package imported here may do work in init(); initorder_test.go checks the
// import graph against a reviewed allow-list (§2.1 rule 3).
//
// Design notes (private): guard-runtime §2, §9;
// ADR 0003;
// ADR 0023.
package hook
