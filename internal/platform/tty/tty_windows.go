// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tty

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	processQueryLimitedInformation = 0x1000 // PROCESS_QUERY_LIMITED_INFORMATION
	processCommandLineInformation  = 60     // PROCESSINFOCLASS ProcessCommandLineInformation
	// commandLineBuffer holds a UNICODE_STRING header and the longest command line Windows
	// allows (32767 UTF-16 units), so one call always fits.
	commandLineBuffer = 1<<16 + 64
)

// toolhelpTree reads processes from a CreateToolhelp32Snapshot (guard-runtime §16, §12.5).
// args is the executable name of the snapshot followed by the arguments of the process's
// command line; isatty is GetConsoleMode (term_windows.go).
type toolhelpTree struct{}

func systemTree() ProcessTree { return toolhelpTree{} }

// Process returns the executable name and command-line arguments of pid and its parent. A pid
// that is not in the snapshot is an error, so Check refuses. A command line that cannot be
// read leaves the name alone, except for a script interpreter, whose script is only in its
// arguments: that refuses. A parent that has exited, or whose id now names a younger process,
// is 0, the end of the walk.
func (toolhelpTree) Process(_ context.Context, pid int) ([]string, int, error) {
	if pid <= 0 {
		return nil, 0, errors.New("process tree: not a process id")
	}
	procs, err := snapshot()
	if err != nil {
		return nil, 0, err
	}
	e, ok := procs[uint32(pid)] //nolint:gosec // G115: pid is positive
	if !ok {
		return nil, 0, errors.New("process tree: process not found")
	}
	name := syscall.UTF16ToString(e.ExeFile[:])
	if name == "" {
		return nil, 0, errors.New("process tree: process without a name")
	}
	args := []string{name}
	if line, err := commandLine(e.ProcessID); err == nil {
		args = append(args, line[1:]...)
	} else if n := base(name); n == "node" || n == "bun" || n == "deno" {
		return nil, 0, errors.New("process tree: command line of a script interpreter not readable")
	}
	live := func(p uint32) bool { _, ok := procs[p]; return ok }
	return args, parentLink(e.ProcessID, e.ParentProcessID, live, startTime), nil
}

// parentLink returns the parent to follow from child: 0 when ppid is 0, no longer running, or
// started after child (Windows does not re-parent an orphan, so its id may be reused). A start
// time that cannot be read keeps the parent: the walk continues, which can only refuse more.
func parentLink(child, ppid uint32, live func(uint32) bool, start func(uint32) (int64, error)) int {
	if ppid == 0 || !live(ppid) {
		return 0
	}
	c, cerr := start(child)
	p, perr := start(ppid)
	if cerr == nil && perr == nil && p > c {
		return 0
	}
	return int(ppid)
}

// snapshot returns the running processes by id.
func snapshot() (map[uint32]syscall.ProcessEntry32, error) {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("process tree: snapshot: %w", err)
	}
	defer func() { _ = syscall.CloseHandle(snap) }()
	procs := map[uint32]syscall.ProcessEntry32{}
	var e syscall.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = syscall.Process32First(snap, &e); err == nil; err = syscall.Process32Next(snap, &e) {
		procs[e.ProcessID] = e
	}
	return procs, nil
}

// startTime returns the creation time of pid in 100 ns units.
func startTime(pid uint32) (int64, error) {
	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, pid)
	if err != nil {
		return 0, fmt.Errorf("process tree: open: %w", err)
	}
	defer func() { _ = syscall.CloseHandle(h) }()
	var created, exited, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(h, &created, &exited, &kernel, &user); err != nil {
		return 0, fmt.Errorf("process tree: times: %w", err)
	}
	return int64(created.HighDateTime)<<32 | int64(created.LowDateTime), nil
}

// commandLine reads the command line of pid (NtQueryInformationProcess,
// ProcessCommandLineInformation) and splits it as Windows programs do (CommandLineToArgvW).
func commandLine(pid uint32) ([]string, error) {
	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, pid)
	if err != nil {
		return nil, fmt.Errorf("process tree: open: %w", err)
	}
	defer func() { _ = syscall.CloseHandle(h) }()
	buf := make([]byte, commandLineBuffer)
	var n uint32
	r, _, _ := syscall.NewLazyDLL("ntdll.dll").NewProc("NtQueryInformationProcess").Call(uintptr(h), processCommandLineInformation,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&n))) //nolint:gosec // G103: the native call takes pointers to the buffer and the length
	if r != 0 {
		return nil, fmt.Errorf("process tree: command line: status %#x", r)
	}
	// UNICODE_STRING: Length (bytes), MaximumLength, then the pointer at the pointer's alignment;
	// the pointer is into buf, and is turned into an offset and checked against it.
	ptr := unsafe.Sizeof(uintptr(0))
	length := uintptr(binary.LittleEndian.Uint16(buf))
	var at uintptr
	if ptr == 8 {
		at = uintptr(binary.LittleEndian.Uint64(buf[8:]))
	} else {
		at = uintptr(binary.LittleEndian.Uint32(buf[4:]))
	}
	off := at - uintptr(unsafe.Pointer(&buf[0]))                                                                 //nolint:gosec // G103: an address compared, not dereferenced
	if at < uintptr(unsafe.Pointer(&buf[0])) || off < 2*ptr || off+length > uintptr(len(buf)) || length%2 != 0 { //nolint:gosec // G103: as above
		return nil, errors.New("process tree: command line: malformed answer")
	}
	units := make([]uint16, length/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(buf[off+2*uintptr(i):])
	}
	line, err := syscall.UTF16PtrFromString(string(utf16.Decode(units)))
	if err != nil {
		return nil, fmt.Errorf("process tree: command line: %w", err)
	}
	var argc int32
	argv, err := syscall.CommandLineToArgv(line, &argc)
	if err != nil {
		return nil, fmt.Errorf("process tree: command line: %w", err)
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(unsafe.Pointer(argv))) }() //nolint:gosec // G103: the array is freed by its address
	if argc < 1 || int(argc) > len(argv) {
		return nil, errors.New("process tree: command line: no program")
	}
	args := make([]string, argc)
	for i := range args {
		args[i] = syscall.UTF16ToString(argv[i][:])
	}
	return args, nil
}
