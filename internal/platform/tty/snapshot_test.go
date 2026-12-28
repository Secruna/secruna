// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tty

import (
	"context"
	"errors"
	"testing"
)

// snapshotTree is a ProcessTree over a fixed snapshot, as the Windows tree is over a real one.
type snapshotTree map[int]snapshotEntry

func (s snapshotTree) Process(_ context.Context, pid int) ([]string, int, error) {
	return snapshotProcess(s, pid)
}

// TestCheckOverSnapshot: Windows keeps the id of a parent that has exited, and the parent of
// the desktop shell always has. The walk ends there and a person passes; an agent below that
// point, and a snapshot without the direct parent, still refuse.
func TestCheckOverSnapshot(t *testing.T) {
	t.Parallel()
	const exited = 900
	cases := []struct {
		name  string
		procs snapshotTree
		ok    bool
	}{
		{name: "desktop shell whose parent exited", ok: true, procs: snapshotTree{
			100: {"powershell.exe", 101}, 101: {"WindowsTerminal.exe", 102}, 102: {"explorer.exe", exited},
		}},
		{name: "chain up to the idle process", ok: true, procs: snapshotTree{100: {"cmd.exe", 4}, 4: {"System", 0}}},
		{name: "agent below the exited parent", procs: snapshotTree{
			100: {"powershell.exe", 101}, 101: {"claude.exe", 102}, 102: {"explorer.exe", exited},
		}},
		{name: "agent whose parent exited", procs: snapshotTree{100: {"cmd.exe", 101}, 101: {"Codex.exe", exited}}},
		{name: "interpreter whose script is not visible", procs: snapshotTree{
			100: {"cmd.exe", 101}, 101: {"node.exe", exited},
		}},
		{name: "ancestor without a name", procs: snapshotTree{100: {"cmd.exe", 101}, 101: {"", exited}}},
		{name: "direct parent not in the snapshot", procs: snapshotTree{102: {"explorer.exe", exited}}},
		{name: "empty snapshot", procs: snapshotTree{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			in, _ := person(nil, nil)
			in.Processes = c.procs
			_, err := Check(t.Context(), in)
			if c.ok && err != nil {
				t.Fatalf("Check = %v, want a person to pass", err)
			}
			if !c.ok && !errors.Is(err, ErrRefused) {
				t.Fatalf("Check = %v, want ErrRefused", err)
			}
		})
	}
}
