// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package paths is responsible for the following (tech-stack, repository
// layout).
//
// Operating-system differences: directories and configuration roots.
//
// A Resolver, built from an injected Env (operating system, home directory,
// environment lookup, directory test), resolves the configuration roots of
// scan-engine §2.4 once and renders logical paths (scan-engine §5.3).
// FromProcess is the production constructor and the only reader of the
// process environment in this package.
//
// Design notes (private): scan-engine §2.4, §3.3, §5.3; conventions §7.
package paths
