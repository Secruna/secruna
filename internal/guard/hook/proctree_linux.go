// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"errors"
	"io"
	"os"
	"strconv"
)

// maxProcFile bounds one read of /proc/<pid>/cmdline or stat. The kernel caps
// the arguments of a process at 6 MiB, whatever its stack limit is, so no
// argument vector passed at its start reaches the bound; a longer one is
// refused instead of being judged from its beginning.
const maxProcFile = 8 << 20

// procfsTree reads the process tree from /proc (guard-runtime §5 signal 5).
type procfsTree struct{}

// systemProcessTree returns the process tree of this machine.
func systemProcessTree() ProcessTree { return procfsTree{} }

// Process reads /proc/<pid>/cmdline and the parent from /proc/<pid>/stat.
func (procfsTree) Process(_ context.Context, pid int) ([]string, int, error) {
	if pid <= 0 {
		return nil, 0, errors.New("process tree: not a process id")
	}

	dir := "/proc/" + strconv.Itoa(pid)

	cmdline, err := readProcFile(dir + "/cmdline")
	if err != nil {
		return nil, 0, err
	}

	stat, err := readProcFile(dir + "/stat")
	if err != nil {
		return nil, 0, err
	}

	parent, err := parseProcStatParent(stat)
	if err != nil {
		return nil, 0, err
	}

	return splitArgs(cmdline), parent, nil
}

func readProcFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the path is /proc/<decimal pid>/<fixed name>.
	if err != nil {
		return nil, errors.New("process tree: process not readable") // the cause is dropped: it names nothing useful
	}

	defer func() { _ = f.Close() }() // read-only: nothing to lose on close

	data, err := io.ReadAll(io.LimitReader(f, maxProcFile+1))
	if err != nil || len(data) > maxProcFile {
		return nil, errors.New("process tree: process not readable")
	}

	return data, nil
}
