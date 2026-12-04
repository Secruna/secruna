// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package changeguard is the change guard of guard.yml: the checks
// "guard / change-guard" and "guard / cooling-off".
//
// It reads the pull request, its changed files with patches (as the GitHub
// API returns them) and the CODEOWNERS of the base, and executes nothing of
// the change. Each guarded rule fails without its label; hidden characters
// fail always. What a check cannot read is not a pass. The package also holds
// rule W9 of the check "workflows" (privileged.go).
//
// Design: design notes, private: sdl §3.5 (the change guard), §3.6 (exceptions,
// cooling-off) and §2.3 (triggers); requirements SEC-126, SEC-127.
package changeguard
