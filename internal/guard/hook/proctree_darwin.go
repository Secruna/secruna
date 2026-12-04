// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"syscall"
	"unsafe"
)

const (
	ctlKern         = 1  // CTL_KERN
	kernArgMax      = 8  // KERN_ARGMAX
	kernProc        = 14 // KERN_PROC
	kernProcPID     = 1  // KERN_PROC_PID
	kernProcArgs2   = 49 // KERN_PROCARGS2
	kinfoProcSize   = 648
	kinfoProcParent = 560     // offset of kp_eproc.e_ppid in struct kinfo_proc (64-bit)
	procArgsLimit   = 8 << 20 // a kern.argmax above this is refused (it is 1 MiB today)
)

// sysctlTree reads the process tree through sysctl kern.procargs2 and
// kern.proc.pid (guard-runtime §5 signal 5). The standard library exports
// no sysctl by numeric name, so the system call is made directly. A tree is
// used by one goroutine: its buffer is shared by the look-ups.
type sysctlTree struct {
	buf []byte // kern.argmax bytes, allocated by the first look-up
}

// systemProcessTree returns the process tree of this machine.
func systemProcessTree() ProcessTree { return &sysctlTree{} }

// Process returns the argument vector and the parent of pid. The buffer of
// kern.procargs2 also holds the environment of the process; only the argc
// argument strings are read from it and nothing else of it is kept or reported.
func (t *sysctlTree) Process(_ context.Context, pid int) ([]string, int, error) {
	if pid <= 0 || pid > 1<<30 {
		return nil, 0, errors.New("process tree: not a process id")
	}

	if t.buf == nil {
		// The kernel refuses a buffer larger than kern.argmax, and a smaller
		// one receives the end of the argument area instead of its beginning.
		var argmax [4]byte
		if n, err := sysctl([]int32{ctlKern, kernArgMax}, argmax[:]); err != nil || n != len(argmax) {
			return nil, 0, errors.New("process tree: kern.argmax not readable")
		}

		size := binary.LittleEndian.Uint32(argmax[:])
		if size == 0 || size > procArgsLimit {
			return nil, 0, errors.New("process tree: kern.argmax out of range")
		}

		t.buf = make([]byte, size)
	}

	info := make([]byte, kinfoProcSize)
	if n, err := sysctl([]int32{ctlKern, kernProc, kernProcPID, int32(pid)}, info); err != nil || n != kinfoProcSize {
		return nil, 0, errors.New("process tree: process not readable")
	}

	parent := int(int32(binary.LittleEndian.Uint32(info[kinfoProcParent:]))) //nolint:gosec // G115: a pid_t is a signed 32-bit value.

	n, err := sysctl([]int32{ctlKern, kernProcArgs2, int32(pid)}, t.buf)
	if err != nil {
		return nil, 0, errors.New("process tree: process not readable")
	}

	args, err := parseProcArgs2(t.buf[:n])
	if err != nil {
		return nil, 0, err
	}

	return args, parent, nil
}

// parseProcArgs2 reads the argument vector from a kern.procargs2 buffer:
// argc, the executable path, NUL padding, then argc NUL-terminated strings.
func parseProcArgs2(buf []byte) ([]string, error) {
	const argcSize = 4

	if len(buf) < argcSize {
		return nil, errors.New("process tree: short argument area")
	}

	argc := int(binary.LittleEndian.Uint32(buf))
	rest := buf[argcSize:]

	end := bytes.IndexByte(rest, 0) // the executable path
	if argc <= 0 || argc > len(rest) || end < 0 {
		return nil, errors.New("process tree: malformed argument area")
	}

	rest = bytes.TrimLeft(rest[end:], "\x00")
	args := make([]string, 0, argc)

	for range argc {
		end := bytes.IndexByte(rest, 0)
		if end < 0 {
			return nil, errors.New("process tree: malformed argument area")
		}

		args = append(args, string(rest[:end]))
		rest = rest[end+1:]
	}

	return args, nil
}

// sysctl reads the value named by mib into buf and returns its length.
func sysctl(mib []int32, buf []byte) (int, error) {
	n := uintptr(len(buf))

	//nolint:gosec // G103: sysctl by numeric name needs the two pointers; both buffers outlive the call.
	_, _, errno := syscall.Syscall6(syscall.SYS___SYSCTL, uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0, 0)
	if errno != 0 {
		return 0, errno
	}

	return int(n), nil
}
