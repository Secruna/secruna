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

// Process returns the executable name of pid and its parent, 0 when that has exited. A pid that
// is not in the snapshot, and a snapshot that cannot be read to its end, are errors, so Check
// refuses.
func (toolhelpTree) Process(_ context.Context, pid int) ([]string, int, error) {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, 0, fmt.Errorf("process tree: snapshot: %w", err)
	}
	defer func() { _ = syscall.CloseHandle(snap) }()
	procs := map[int]snapshotEntry{}
	var e syscall.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = syscall.Process32First(snap, &e); err == nil; err = syscall.Process32Next(snap, &e) {
		procs[int(e.ProcessID)] = snapshotEntry{name: syscall.UTF16ToString(e.ExeFile[:]), parent: int(e.ParentProcessID)}
	}
	// Only a complete list tells that a parent has exited.
	if !errors.Is(err, syscall.ERROR_NO_MORE_FILES) {
		return nil, 0, fmt.Errorf("process tree: snapshot: %w", err)
	}
	return snapshotProcess(procs, pid)
}
