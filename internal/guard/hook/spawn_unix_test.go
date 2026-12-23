// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package hook

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

// groupAttr starts cmd in the process group pgid; 0 leaves it in the group of the test.
func groupAttr(cmd *exec.Cmd, pgid int) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: pgid != 0, Pgid: pgid}
}

// startClient runs a client process that leads a new process group and lives until it is killed.
func startClient(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "client-helper") //nolint:gosec // G702: the test binary itself, re-run as a client process.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if _, err := cmd.StdinPipe(); err != nil { // open until Wait
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd
}

// TestSpawnSurvivesGroupKill (criterion 5): a client that kills the hook's process group on timeout does not kill
// the spawned secruna sync, because the hook starts it in a new session (Setsid). The client stays in the group: the
// hook may exit before the kill, and macOS answers EPERM for a group in which only an exited process is left.
func TestSpawnSurvivesGroupKill(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home := enrolledHome(t, bin)
	client := startClient(t)
	pgid := client.Process.Pid
	hook := startHook(t, home, pgid)
	waitFor(t, "the sync to hold its lock", func() bool { return len(names(t, filepath.Join(home, "network"))) == 1 })
	child, err := strconv.Atoi(names(t, filepath.Join(home, "network"))[0])
	if err != nil {
		t.Fatal(err)
	}
	if got, err := syscall.Getpgid(child); err != nil || got == pgid {
		t.Fatalf("sync process group %d (%v), want one other than the hook's %d", got, err, pgid)
	}
	// The client's timeout: SIGKILL to the whole group.
	if err := syscall.Kill(-pgid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = hook.Wait() // killed, or already exited
	_ = client.Wait()
	if status, ok := client.ProcessState.Sys().(syscall.WaitStatus); !ok || status.Signal() != syscall.SIGKILL {
		t.Fatalf("the kill did not reach the group: %v", client.ProcessState)
	}
	waitFor(t, "the sync to finish after the group kill", func() bool { return len(names(t, filepath.Join(home, "done"))) == 1 })
}
