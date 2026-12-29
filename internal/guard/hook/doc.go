// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package hook is the hook entry point of the secruna binary: read payload,
// adapt, classify, evaluate, respond, log.
//
// cmd/secruna dispatches to Main before the root command exists. Main sets the
// memory limit and the collector percentage, parses exactly --client, --event
// and --home, arms a watchdog with the 2,000 ms local deadline, and delivers one
// answer through an output mutex shared with the watchdog (§2.1, §9.1).
//
// The pipeline (§2.2) reads state only under --home, whose owner and mode it
// checks first (home.go). It decodes the payload per client, detects the session
// mode, loads the compiled policy, classifies and evaluates the call, resolves
// an Ask, renders the answer and appends the record.
//
// A failure of the hook itself, a panic included, is answered by the failure
// rule of §9 (failure.go): it fails open in observe mode, or in an interactive
// session whose policy sets on_error: allow, and fails closed otherwise and when
// the mode is not known.
//
// No package imported here may do work in init(); initorder_test.go checks the
// import graph against a reviewed allow-list (§2.1 rule 3).
//
// Design notes (private): guard-runtime §2, §9;
// ADR 0003;
// ADR 0023.
package hook
