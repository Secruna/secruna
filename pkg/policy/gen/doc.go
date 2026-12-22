// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package gen generates the benchmark policy of the latency budget (PR-37, NFR-3.1): a
// document with a given number of rules, scopes and MCP servers and the rule mix of the
// latency harness. BenchmarkEvaluate200 of pkg/policy reads it. tools/benchhook gen-policy
// is meant to write the same text, so that the in-process figure and the per-process figure
// are about one policy; it does not call this package yet.
//
// The output depends on the three numbers only: no clock, no randomness, no map order.
//
// Design notes (private): guard-runtime §20.1 item 1;
// policy-language A.5.3 (complexity and the 5 ms budget).
package gen
