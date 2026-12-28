// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os/exec"
	"syscall"
	"unsafe"
)

// Keep a query handle open across Wait, which closes os.Process's own handle.
// A missing measurement stays zero and compare refuses it.
func waitMeasured(cmd *exec.Cmd) (int64, error) {
	const processVMRead = 0x0010                                                                                       // PROCESS_VM_READ of processthreadsapi.h
	h, openErr := syscall.OpenProcess(syscall.PROCESS_QUERY_INFORMATION|processVMRead, false, uint32(cmd.Process.Pid)) //nolint:gosec // G115: a Windows process id is a DWORD
	if openErr != nil {
		err := cmd.Wait()
		return 0, err
	}
	defer func() { _ = syscall.CloseHandle(h) }()
	err := cmd.Wait()
	var counters struct {
		Size, PageFaultCount                               uint32
		PeakWorkingSetSize, WorkingSetSize                 uintptr
		QuotaPeakPagedPoolUsage, QuotaPagedPoolUsage       uintptr
		QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage uintptr
		PagefileUsage, PeakPagefileUsage                   uintptr
	}
	counters.Size = uint32(unsafe.Sizeof(counters))
	//nolint:gosec // G103: the Win32 output structure lives through this synchronous call.
	ok, _, _ := syscall.NewLazyDLL("psapi.dll").NewProc("GetProcessMemoryInfo").Call(uintptr(h), uintptr(unsafe.Pointer(&counters)), uintptr(counters.Size))
	if ok == 0 {
		return 0, err
	}
	return int64(counters.PeakWorkingSetSize / 1024), err //nolint:gosec // G115: a size in KiB fits int64
}
