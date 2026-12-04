// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command benchhook is the hook benchmark harness: gen-policy writes the deterministic
// benchmark policy, latency measures hook processes spawned through os/exec (per process, per
// Cursor tool call, cache miss, peak RSS, harness overhead, step timings with --steps) into
// bench/latency.json, and compare is the CI regression gate against a stored baseline; import and
// replay build the replay corpus and measure it against a template (replay safety and Ask budget).
//
// Design notes (private): guard-runtime §20.1-§20.4; nfr §9.
package main
