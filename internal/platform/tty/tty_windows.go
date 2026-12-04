// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tty

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

// toolhelpTree reads processes from a CreateToolhelp32Snapshot (guard-runtime §16, §12.5).
// The snapshot holds the executable name and the parent, not the command line, so args is the
// executable name alone; isatty is GetConsoleMode (term_windows.go).
type toolhelpTree struct{}

func systemTree() ProcessTree { return toolhelpTree{} }

// Process returns the executable name of pid and its parent. A pid that is not in the snapshot
// is an error, so Check refuses.
func (toolhelpTree) Process(_ context.Context, pid int) ([]string, int, error) {
	if pid <= 0 {
		return nil, 0, errors.New("process tree: not a process id")
	}
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, 0, fmt.Errorf("process tree: snapshot: %w", err)
	}
	defer func() { _ = syscall.CloseHandle(snap) }()
	var e syscall.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = syscall.Process32First(snap, &e); err == nil; err = syscall.Process32Next(snap, &e) {
		if int(e.ProcessID) == pid {
			name := syscall.UTF16ToString(e.ExeFile[:])
			if name == "" {
				return nil, 0, errors.New("process tree: process without a name")
			}
			return []string{name}, int(e.ParentProcessID), nil
		}
	}
	return nil, 0, errors.New("process tree: process not found")
}
