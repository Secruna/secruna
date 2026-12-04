// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tty

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
)

const maxProcFile = 2 << 20 // a longer /proc file is refused, not judged from its beginning

// procfsTree reads processes from /proc.
type procfsTree struct{}

func systemTree() ProcessTree { return procfsTree{} }

// Process reads /proc/<pid>/cmdline and the parent from /proc/<pid>/stat. A kernel thread or
// zombie has an empty command line; its name in stat is used instead.
func (procfsTree) Process(_ context.Context, pid int) ([]string, int, error) {
	if pid <= 0 {
		return nil, 0, errors.New("process tree: not a process id")
	}

	dir := "/proc/" + strconv.Itoa(pid)

	stat, err := readProcFile(dir + "/stat")
	if err != nil {
		return nil, 0, err
	}

	// stat is "pid (comm) state ppid ..."; comm may contain spaces and parentheses.
	open, end := bytes.IndexByte(stat, '('), bytes.LastIndexByte(stat, ')')
	if open < 0 || end < open {
		return nil, 0, errors.New("process tree: malformed stat")
	}

	fields := strings.Fields(string(stat[end+1:]))
	if len(fields) < 2 {
		return nil, 0, errors.New("process tree: malformed stat")
	}

	parent, err := strconv.Atoi(fields[1])
	if err != nil {
		return nil, 0, errors.New("process tree: malformed stat")
	}

	cmdline, err := readProcFile(dir + "/cmdline")
	if err != nil {
		return nil, 0, err
	}

	args := strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00")
	if len(args) == 0 || args[0] == "" {
		args = []string{string(stat[open+1 : end])}
	}

	return args, parent, nil
}

func readProcFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the path is /proc/<decimal pid>/<fixed name>.
	if err != nil {
		return nil, errors.New("process tree: process not readable")
	}

	defer func() { _ = f.Close() }() // read-only: nothing to lose on close

	data, err := io.ReadAll(io.LimitReader(f, maxProcFile+1))
	if err != nil || len(data) > maxProcFile {
		return nil, errors.New("process tree: process not readable")
	}

	return data, nil
}
