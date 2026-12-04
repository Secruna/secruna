// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package model holds the types of the normalised configuration model that
// rules query: values with Unknown and source locations, nodes with their
// common fields, the index of nodes by kind, JSON-pointer resolution with
// the * and ** wildcards, and the secret probe that replaces every string
// pkg/secrets flags. No parsing, no I/O.
//
// Design notes (private): scan-engine §3.4 (model), §4.3 (wildcards),
// §5.4 (secret handling).
package model
