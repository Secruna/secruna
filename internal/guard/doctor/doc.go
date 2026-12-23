// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package doctor is responsible for the following (tech-stack, repository
// layout).
//
// Guard health checks.
//
// Run makes checks 1 to 8 of §13.2, check 10 (CheckRegistrationHome: every Guard
// registration carries --home with the resolved home; ADR 0023) and, on an
// enrolled device, check 9 (Control). DetectClaudePlugin reads the plugin
// install fields (§11.5). The caller supplies the checks that need other
// packages: the client version, managed settings, the policy, Control and the
// managed configuration.
//
// The managed_config line appears only when a managed configuration exists. It
// is ok for a trusted source and fail for one that is ignored: the caller's
// detail names managed_config_untrusted (owner or permissions) or
// managed_config_invalid (content). This package does not read the managed
// configuration itself.
//
// Design notes (private): guard-runtime §13.
package doctor
