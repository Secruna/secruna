// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package doctor is responsible for the following (tech-stack, repository
// layout).
//
// Guard health checks.
//
// Implemented so far: DetectClaudePlugin (plugin install fields, §11.5) and
// CheckRegistrationHome (check 10 of §13.2: every Guard registration carries
// --home with the resolved home; ADR 0023). The guard doctor command, which
// reads the client files and runs the checks, is not implemented.
//
// Design notes (private): guard-runtime §13.
package doctor
