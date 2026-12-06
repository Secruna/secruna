// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hook

import "syscall"

// detached puts secruna sync in a new session, out of the client's process group: a client that kills the hook's
// group on timeout does not kill it (guard-runtime §2.6 step 4).
func detached() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }
