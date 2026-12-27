// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"os/exec"
	"testing"
)

func groupAttr(*exec.Cmd, int) {}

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
