// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

const ctrlBreakEvent = 1 // CTRL_BREAK_EVENT of wincon.h

// groupAttr does nothing: Windows cannot start a process in an existing group other than that of its parent.
func groupAttr(*exec.Cmd, int) {}

// TestSpawnSurvivesGroupTermination (guard-runtime §2.6 step 4 and §16): a client that ends the hook's process
// group (CTRL_BREAK_EVENT to the group, then TerminateProcess of its leader) does not end the spawned secruna sync,
// because the hook starts it with DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW: it has no console
// and a group of its own. The group leader stays alive while the sync holds its lock, so the group still exists
// when it is ended. A sync started without those flags shares the console and the group and dies with them.
func TestSpawnSurvivesGroupTermination(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home := enrolledHome(t, bin)
	leader := exec.CommandContext(t.Context(), os.Args[0], "group-leader", home) //nolint:gosec // G204: the test binary itself, re-run as the client's process group leader.
	leader.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
	if err := leader.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = leader.Process.Kill(); _ = leader.Wait() })
	waitFor(t, "the sync to hold its lock", func() bool { return len(names(t, filepath.Join(home, "network"))) == 1 })

	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("GenerateConsoleCtrlEvent")
	if r, _, e := proc.Call(ctrlBreakEvent, uintptr(leader.Process.Pid)); r == 0 {
		t.Fatalf("GenerateConsoleCtrlEvent to the hook's process group: %v", e)
	}
	_ = leader.Process.Kill() // TerminateProcess; the leader may already have ended on the break
	_ = leader.Wait()
	waitFor(t, "the sync to finish after the group was ended", func() bool { return len(names(t, filepath.Join(home, "done"))) == 1 })
}

// TestDetachedCreationFlags: secruna sync starts with DETACHED_PROCESS (0x8), CREATE_NEW_PROCESS_GROUP (0x200) and
// CREATE_NO_WINDOW (0x8000000) of the Windows API and with nothing else set (guard-runtime §2.6 step 4).
func TestDetachedCreationFlags(t *testing.T) {
	attr := detached()
	if attr.CreationFlags != 0x08000208 {
		t.Errorf("creation flags %#x, want 0x8000208", attr.CreationFlags)
	}
	if attr.CmdLine != "" || attr.HideWindow || attr.Token != 0 || attr.ParentProcess != 0 || len(attr.AdditionalInheritedHandles) != 0 {
		t.Errorf("attributes %+v, want only the creation flags", attr)
	}
}
