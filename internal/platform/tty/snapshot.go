// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tty

import "errors"

// snapshotEntry is one process of a snapshot: its executable name and the recorded parent.
type snapshotEntry struct {
	name   string
	parent int
}

// snapshotProcess answers ProcessTree.Process from a snapshot of every running process. A pid
// that is not in it is an error. A parent that is not in it has exited: Windows keeps the id of
// an exited parent, where Unix gives the orphan to process 1, so the tree ends there (parent 0).
// Every desktop shell is such an orphan.
func snapshotProcess(procs map[int]snapshotEntry, pid int) ([]string, int, error) {
	if pid <= 0 {
		return nil, 0, errors.New("process tree: not a process id")
	}
	p, ok := procs[pid]
	if !ok {
		return nil, 0, errors.New("process tree: process not found")
	}
	if p.name == "" {
		return nil, 0, errors.New("process tree: process without a name")
	}
	if _, running := procs[p.parent]; !running {
		return []string{p.name}, 0, nil
	}
	return []string{p.name}, p.parent, nil
}
