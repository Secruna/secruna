// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package permtest

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

const (
	seFileObject      = 1   // SE_OBJECT_TYPE SE_FILE_OBJECT
	daclSecurityInfo  = 0x4 // DACL_SECURITY_INFORMATION
	sddlRevision1     = 1   // SDDL_REVISION_1
	denyListingForAll = "(D;;0x1;;;WD)"
)

func advapi32(name string) *syscall.LazyProc { return syscall.NewLazyDLL("advapi32.dll").NewProc(name) }

// denyListing puts an entry that denies Everyone FILE_LIST_DIRECTORY in
// front of the DACL of dir; traversal stays allowed. The restore function
// sets the DACL as it was.
func denyListing(dir string) (func() error, error) {
	if err := dropBackup(); err != nil {
		return nil, err
	}

	sddl, err := daclSDDL(dir)
	if err != nil {
		return nil, err
	}

	open := strings.IndexByte(sddl, '(')
	if !strings.HasPrefix(sddl, "D:") || open < 0 {
		return nil, fmt.Errorf("permtest: unexpected DACL %q", sddl)
	}

	if err := setDACL(dir, sddl[:open]+denyListingForAll+sddl[open:]); err != nil {
		return nil, err
	}

	return func() error { return setDACL(dir, sddl) }, nil
}

// daclSDDL returns the DACL of path as SDDL.
func daclSDDL(path string) (string, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return "", fmt.Errorf("permtest: %w", err)
	}

	var sd uintptr
	if r, _, _ := advapi32("GetNamedSecurityInfoW").Call(uintptr(unsafe.Pointer(name)), seFileObject, daclSecurityInfo, 0, 0, 0, 0, uintptr(unsafe.Pointer(&sd))); r != 0 { //nolint:gosec // G103: Win32 pointer arguments
		return "", fmt.Errorf("permtest: GetNamedSecurityInfoW: %w", syscall.Errno(r))
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(sd)) }()

	var text *uint16
	var length uint32
	if r, _, e := advapi32("ConvertSecurityDescriptorToStringSecurityDescriptorW").Call(sd, sddlRevision1, daclSecurityInfo, uintptr(unsafe.Pointer(&text)), uintptr(unsafe.Pointer(&length))); r == 0 { //nolint:gosec // G103: Win32 pointer arguments
		return "", fmt.Errorf("permtest: security descriptor: %w", e)
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(uintptr(unsafe.Pointer(text)))) }() //nolint:gosec // G103: Win32 pointer arguments

	return syscall.UTF16ToString(unsafe.Slice(text, length)), nil //nolint:gosec // G103: the descriptor text LocalAlloc returned, of the reported length
}

// setDACL sets the DACL of path from SDDL.
func setDACL(path, sddl string) error {
	text, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return fmt.Errorf("permtest: %w", err)
	}

	var sd uintptr
	if r, _, e := advapi32("ConvertStringSecurityDescriptorToSecurityDescriptorW").Call(uintptr(unsafe.Pointer(text)), sddlRevision1, uintptr(unsafe.Pointer(&sd)), 0); r == 0 { //nolint:gosec // G103: Win32 pointer arguments
		return fmt.Errorf("permtest: descriptor %q: %w", sddl, e)
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(sd)) }()

	var present, defaulted int32
	var dacl uintptr
	if r, _, e := advapi32("GetSecurityDescriptorDacl").Call(sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&dacl)), uintptr(unsafe.Pointer(&defaulted))); r == 0 || present == 0 { //nolint:gosec // G103: Win32 pointer arguments
		return errors.Join(errors.New("permtest: no DACL in the descriptor"), e)
	}

	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("permtest: %w", err)
	}

	if r, _, _ := advapi32("SetNamedSecurityInfoW").Call(uintptr(unsafe.Pointer(name)), seFileObject, daclSecurityInfo, 0, 0, dacl, 0); r != 0 { //nolint:gosec // G103: Win32 pointer argument
		return fmt.Errorf("permtest: SetNamedSecurityInfoW: %w", syscall.Errno(r))
	}

	return nil
}

// dropBackup disables SeBackupPrivilege in the token of this process.
// A process of an administrator that the MSYS2 runtime of Git for Windows
// started (the bash of a CI runner) holds it enabled, and with it a
// directory opened with FILE_FLAG_BACKUP_SEMANTICS, as os.Open opens one,
// can be listed whatever its DACL says. It is not enabled again, so that
// tests that run in parallel do not race on it; disabling it twice is the
// same as once.
func dropBackup() error {
	process, err := syscall.GetCurrentProcess()
	if err != nil {
		return fmt.Errorf("permtest: %w", err)
	}

	var token syscall.Token
	if err := syscall.OpenProcessToken(process, syscall.TOKEN_ADJUST_PRIVILEGES|syscall.TOKEN_QUERY, &token); err != nil {
		return fmt.Errorf("permtest: process token: %w", err)
	}
	defer func() { _ = token.Close() }()

	name, err := syscall.UTF16PtrFromString("SeBackupPrivilege")
	if err != nil {
		return fmt.Errorf("permtest: %w", err)
	}

	// TOKEN_PRIVILEGES with one LUID_AND_ATTRIBUTES whose attributes are 0:
	// the privilege disabled.
	var privileges struct {
		Count      uint32
		LowPart    uint32
		HighPart   int32
		Attributes uint32
	}
	if r, _, e := advapi32("LookupPrivilegeValueW").Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&privileges.LowPart))); r == 0 { //nolint:gosec // G103: Win32 pointer arguments
		return fmt.Errorf("permtest: LookupPrivilegeValueW: %w", e)
	}
	privileges.Count = 1

	if r, _, e := advapi32("AdjustTokenPrivileges").Call(uintptr(token), 0, uintptr(unsafe.Pointer(&privileges)), 0, 0, 0); r == 0 { //nolint:gosec // G103: Win32 pointer argument
		return fmt.Errorf("permtest: AdjustTokenPrivileges: %w", e)
	}

	return nil
}
