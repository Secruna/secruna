// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package cli

import (
	"fmt"
	"syscall"
	"unsafe"
)

// windowsVersion returns major.minor.build of the running system, or nil. RtlGetNtVersionNumbers, unlike
// GetVersion, does not depend on the application manifest; the high bits of its build number are flags.
func windowsVersion() []byte {
	var major, minor, build uint32
	proc := syscall.NewLazyDLL("ntdll.dll").NewProc("RtlGetNtVersionNumbers")
	if proc.Find() != nil {
		return nil
	}
	_, _, _ = proc.Call(uintptr(unsafe.Pointer(&major)), uintptr(unsafe.Pointer(&minor)), uintptr(unsafe.Pointer(&build))) //nolint:gosec // G103: Win32 pointer arguments
	if major == 0 {
		return nil
	}
	return fmt.Appendf(nil, "%d.%d.%d", major, minor, build&0xffff)
}
