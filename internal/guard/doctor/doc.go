// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package doctor is responsible for the following (tech-stack, repository
// layout).
//
// Guard health checks.
//
// Implemented: DetectClaudePlugin (plugin install fields, §11.5), and Run,
// which guard doctor calls: checks 1 to 9 of §13.2 and check 10, that every
// Guard registration carries --home with the recorded home (ADR 0023) and that
// no settings file of the install sets a redirecting env variable. The Codex
// config.toml and settings files outside the install are not read for check 10.
//
// Design notes (private): guard-runtime §13.
package doctor
