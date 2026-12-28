// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package policy parses, validates, lints, merges, compiles, evaluates and explains
// secruna.policy/v1 and builds the decision record (tech-stack, repository
// layout).
//
// # Public API
//
// Parse reads one policy document, YAML 1.2 core schema or JSON, within the size limits of A.2,
// refuses duplicate keys, custom tags, a core tag that does not match its value and the
// non-specific tag '!' on a scalar value, validates the document against the embedded schema
// secruna.policy/v1 and returns the model of model.go: every top-level key of A.2.1, rules
// (A.3), the then forms and ask options of A.3.1 and the matchers of A.3.2.
// Document.Position gives the line and column of every key. A refused document yields
// diagnostics of the form <file>:<line>:<column>: <code> <message> with the codes POL-E001,
// POL-E002 and POL-E003 of A.9; an unknown key or matcher is always an error (PR-34, A.10 rule
// 1). The layer of a document is given by the caller (A.2).
//
// Merge builds the effective policy of the layers (A.5, A.6). Check gives the semantic errors
// (POL-E010 and later) with the diagnostics of Merge (POL-W020 among them) and POL-W041, Lint
// the other warnings and the notes (POL-W010 to POL-W017, POL-W021 to POL-W024, POL-I001,
// POL-I002) and RunTests the results of the embedded tests (A.8). Validate, the entry point of
// guard validate (FR-3.3), runs schema validation, Check, Lint and RunTests in that order and
// returns the counts and the exit code the CLI prints (ux §2.4).
//
// NewPolicy and Evaluate are Evaluate(action, policy, now) of A.5.3 under the strictest-wins
// semantics of ADR 0002; the result is the decision record secruna.decision/v1 (A.7). Evaluate
// is total and performs no I/O: without an action or a compiled policy the record is blocked.
// Compile, Compiled.Encode, Decode and Compiled.Evaluate are the compiled form
// secruna.compiled-policy/v1 (C.6) that the hook reads; Hash gives its policy_hash. Explanation
// is what guard explain prints (FR-3.17, A.7). WeakeningSummary lists what makes one policy less
// strict than another (C.13).
//
// # Stated limits
//
// POL-W014 (unreachable), POL-W015 (shadowed) and POL-W016 (conflicting matchers) compare
// matcher sets structurally only: they never solve glob or regular-expression containment. They
// are sound but not complete: what they report holds, and some unreachable, shadowed or
// conflicting rules are not reported. A policy without a POL-W014 or POL-W015 warning is
// therefore not shown to be free of unreachable or shadowed rules.
//
// A decision is made over the normalised Action of pkg/action, so the limits of
// guard-classification §11 (PR-22) bound what a rule can express: a rule matches the
// arguments of a tool call, not what a program does after it starts.
//
// RunTests applies the secrets settings of the effective policy (custom, disable, allow) to the
// synthetic action, as A.2.1 defines them. The normalisation of a real tool call in pkg/action
// detects with the built-in patterns only. A passing embedded test that depends on one of these
// settings therefore does not show that the hook decides the same way.
//
// Compiling a policy into a client's native settings and hooks (Part B) is not done here but in
// internal/guard/compile; POL-I002 takes its compile notes from the caller. WeakeningSummary
// (C.13) does not detect the structural kinds that weakening.go names, so an empty summary does
// not show that a policy is as strict as the one before it.
//
// Design notes (private): policy-language Part A (A.2, A.2.1, A.3, A.3.1, A.5, A.6, A.7,
// A.8, A.9, A.10, A.14) and Part C (C.6, C.13); conventions §2 (durations);
// guard-classification §11;
// ADR 0002.
package policy
