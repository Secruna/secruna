// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package egress

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// ownSession starts cmd in a session of its own, without a controlling
// terminal, and makes its cancellation kill the whole process group: killing
// only the tracer would detach the traced processes and leave them running.
func ownSession(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
}
