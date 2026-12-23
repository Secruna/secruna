// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package action holds the normalised Action secruna.action/v1, the digest of the raw tool
// input and the action fingerprint.
//
// # Public API
//
// Action is the record type; Encode, Decode and Validate apply the schema action-v1 and the
// presence and absence rules of guard-classification §2.1 (an absent member is omitted,
// never null). InputSHA256 is the member input_sha256. Fingerprint is the version-1 action
// fingerprint, which binds a local grant to one exact action. ContentMembers and
// WithoutContent mark the members that hold content and that no projection may carry (§2.2).
//
// Normalise is the assembly point of guard-classification §1 and §2: it maps the payload of
// a hook event to an Action with normalised paths (§4), repository identity (§5), the shell
// member (§6), hosts (§7), secret findings (§8.6) and the MCP server identity (§3.4). Env
// carries what the hook knows: the session mode, the time, the MCP launch definitions.
// NormalisePath (§4.2), RepoIdentity (§5), CompileGlob (§4.5) and NewScopes (the built-in
// scopes of §4.4) are exported for the policy matchers of pkg/policy.
//
// # Decisions recorded during part G1A
//
// Who maps payloads (ADR 0027 (proposed), decision 2). The documents place the per-client mapping both here (guard-classification
// §1, §3) and in the adapters (tech-stack §3.1). This package owns the mapping as data,
// clientmap.yaml (§3.5), with its format, its loader and the unknown-tool row. The rows per
// client and the decoding of each client's payload are filled by the adapter tasks of part G1B;
// until then clientmap.yaml holds the rows the conformance vectors need, and one reader takes
// the payload members of all three clients.
//
// Import direction (decision W5-17; ADR 0027 decision 1). This package imports pkg/classify;
// pkg/classify does not import this package. Path normalisation and the built-in scopes reach
// the classifier as functions in classify.Scope.
//
// Interim: the shell member is built from classify.Unwrap, and its hosts, network tags and API
// destinations from the classification table (classify.Table.NetworkCommand). Normalise does not
// call classify.Classify, which needs the scopes of the policy: the hook calls it on the Action
// and replaces the class, the tags, the segments and the paths, but not the hosts. Until then a
// segment without the network is class unknown, never read or local (cd excepted).
//
// I/O: Normalise only reads. It resolves paths (NormalisePath), finds the repository
// (RepoIdentity) and reads <repository root>/.git/config for the remotes of git commands. A
// remote of another repository or of an included config is the host "<unknown>".
//
// FingerprintV2 is the version-2 fingerprint of an approver-routed request (§2.3, ADR 0024):
// the version-1 members and the content bindings that ComputeBindings reads from the work
// tree and the environment. BindingsSHA256 is the digest sent when a grant is consumed, and
// ChangedBindings names the members that differ between two moments. The hook computes them
// on the approver route only; local grants keep version 1.
//
// # Stated limits
//
// The limits of guard-classification §11 (PR-22) apply to every Action this package builds:
// Guard evaluates the arguments of a tool call, not what a program does after it starts (item
// 1); host extraction sees only syntactically visible destinations (item 3); path case folding
// is by operating system, not by volume (item 4, §4.2 step 9); the Cursor file-tool keys and the
// Codex apply_patch grammar are unverified, and an input that does not parse yields
// paths_unresolved (item 7).
//
// Design notes (private): guard-classification §1 to §5, §7, §8.6, §9.2, §11;
// conventions §4, §4.2.
package action
