// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package apply is responsible for the following (tech-stack, repository
// layout).
//
// Install, update and remove hooks and settings atomically, with backups.
//
// It implements the apply transaction of §11.1, the manifest of §11.2 and the JSON merge of policy-language B.4.
//
// Design notes (private): guard-runtime §11.
package apply
