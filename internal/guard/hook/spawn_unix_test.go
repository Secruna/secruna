// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package hook

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

func groupAttr(cmd *exec.Cmd, setpgid bool) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: setpgid}
}

// TestSpawnSurvivesGroupKill (criterion 5): a client that kills the hook's process group on timeout does not kill
// the spawned secruna sync, because the hook starts it in a new session (Setsid).
func TestSpawnSurvivesGroupKill(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home := enrolledHome(t, bin)
	hook := startHook(t, home, true) // the client puts the hook in a process group of its own
	pgid := hook.Process.Pid
	waitFor(t, "the sync to hold its lock", func() bool { return len(names(t, filepath.Join(home, "network"))) == 1 })
	child, err := strconv.Atoi(names(t, filepath.Join(home, "network"))[0])
	if err != nil {
		t.Fatal(err)
	}
	if got, err := syscall.Getpgid(child); err != nil || got == pgid {
		t.Fatalf("sync process group %d (%v), want one other than the hook's %d", got, err, pgid)
	}
	// The client's timeout: SIGKILL to the whole group. No member left is fine (the hook may have exited).
	if err := syscall.Kill(-pgid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		t.Fatal(err)
	}
	_ = hook.Wait()
	waitFor(t, "the sync to finish after the group kill", func() bool { return len(names(t, filepath.Join(home, "done"))) == 1 })
}
