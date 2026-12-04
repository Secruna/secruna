// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package state is responsible for the following (tech-stack, repository
// layout).
//
// Files under $SECRUNA_HOME (manifest, trust, pause, exceptions).
//
// Status: the repository-policy trust store of §12.1 (trust.go). The manifest, pause
// and exceptions stores are not implemented yet.
//
// Design notes (private): guard-runtime §12, §18; conventions §7.
package state
