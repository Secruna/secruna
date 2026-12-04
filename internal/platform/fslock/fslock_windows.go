// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package fslock

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

const (
	lockfileFailImmediately = 0x1
	lockfileExclusiveLock   = 0x2
	errorLockViolation      = syscall.Errno(33)
)

// tryLock takes LockFileEx(LOCKFILE_EXCLUSIVE_LOCK|LOCKFILE_FAIL_IMMEDIATELY) on the first byte
// of f; it returns false when another handle holds it.
func tryLock(f *os.File) (bool, error) {
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("LockFileEx")
	ol := new(syscall.Overlapped)

	r, _, err := proc.Call(f.Fd(), lockfileExclusiveLock|lockfileFailImmediately, 0, 1, 0,
		uintptr(unsafe.Pointer(ol))) //nolint:gosec // G103: the Win32 call takes a pointer to an OVERLAPPED.

	switch {
	case r != 0:
		return true, nil
	case errors.Is(err, errorLockViolation):
		return false, nil
	default:
		return false, err
	}
}

func unlock(f *os.File) error {
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("UnlockFileEx")
	ol := new(syscall.Overlapped)

	r, _, err := proc.Call(f.Fd(), 0, 1, 0,
		uintptr(unsafe.Pointer(ol))) //nolint:gosec // G103: the Win32 call takes a pointer to an OVERLAPPED.
	if r == 0 {
		return err
	}

	return nil
}
