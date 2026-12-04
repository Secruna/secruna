// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tty

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"syscall"
	"unsafe"
)

const (
	ctlKern       = 1  // CTL_KERN
	kernProc      = 14 // KERN_PROC
	kernProcPID   = 1  // KERN_PROC_PID
	kernProcArgs2 = 49 // KERN_PROCARGS2
	kinfoProcSize = 648
	kinfoComm     = 243     // offset of kp_proc.p_comm (MAXCOMLEN+1 bytes) in struct kinfo_proc (64-bit)
	kinfoParent   = 560     // offset of kp_eproc.e_ppid
	procArgsSize  = 1 << 20 // kern.argmax today; a larger argument area is read as the executable name only
)

// sysctlTree reads processes through sysctl kern.proc.pid and kern.procargs2.
type sysctlTree struct{}

func systemTree() ProcessTree { return sysctlTree{} }

// Process returns the argument vector and the parent of pid. When the argument area cannot be
// read (a process of another user), the vector is the kernel's executable name alone. Nothing
// but the argument strings is kept from the argument area, which also holds the environment.
func (sysctlTree) Process(_ context.Context, pid int) ([]string, int, error) {
	if pid <= 0 || pid > 1<<30 {
		return nil, 0, errors.New("process tree: not a process id")
	}

	info := make([]byte, kinfoProcSize)
	if n, err := sysctl([]int32{ctlKern, kernProc, kernProcPID, int32(pid)}, info); err != nil || n != kinfoProcSize {
		return nil, 0, errors.New("process tree: process not readable")
	}

	parent := int(int32(binary.LittleEndian.Uint32(info[kinfoParent:]))) //nolint:gosec // G115: a pid_t is a signed 32-bit value.
	comm := info[kinfoComm : kinfoComm+17]
	if i := bytes.IndexByte(comm, 0); i >= 0 {
		comm = comm[:i]
	}

	buf := make([]byte, procArgsSize)
	if n, err := sysctl([]int32{ctlKern, kernProcArgs2, int32(pid)}, buf); err == nil {
		if args := parseProcArgs2(buf[:n]); len(args) > 0 {
			return args, parent, nil
		}
	}

	return []string{string(comm)}, parent, nil
}

// parseProcArgs2 reads the argument vector from a kern.procargs2 buffer: argc, the executable
// path, NUL padding, then argc NUL-terminated strings. A malformed buffer gives nil.
func parseProcArgs2(buf []byte) []string {
	if len(buf) < 4 {
		return nil
	}

	argc := int(binary.LittleEndian.Uint32(buf))
	rest := buf[4:]

	end := bytes.IndexByte(rest, 0)
	if argc <= 0 || argc > len(rest) || end < 0 {
		return nil
	}

	rest = bytes.TrimLeft(rest[end:], "\x00")
	args := make([]string, 0, argc)

	for range argc {
		end := bytes.IndexByte(rest, 0)
		if end < 0 {
			return nil
		}

		args = append(args, string(rest[:end]))
		rest = rest[end+1:]
	}

	return args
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
