// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package egress

import "os/exec"

// ownSession does nothing: Main refuses to trace on this platform.
func ownSession(*exec.Cmd) {}
