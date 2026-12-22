// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package versions

import (
	"fmt"
	"path/filepath"
	"syscall"
	"unsafe"
)

const (
	seFileObject  = 1   // SE_OBJECT_TYPE SE_FILE_OBJECT
	ownerAndDACL  = 0x5 // OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
	sddlRevision1 = 1   // SDDL_REVISION_1
)

// untrusted returns why the file at path, or its directory, may be written
// by a principal other than the current user, Administrators, SYSTEM and
// TrustedInstaller (scan-engine §1.3, condition 2); "" when neither may.
// A descriptor that cannot be read refuses the program.
func untrusted(path string) string {
	user, err := currentUserSID()
	if err != nil {
		return "the write permissions cannot be checked: the current user is unknown"
	}

	if sddl, err := fileSDDL(path); err != nil || writableSDDL(sddl, user) {
		return "the file is writable by another user, or its permissions cannot be read"
	}

	if sddl, err := fileSDDL(filepath.Dir(path)); err != nil || writableSDDL(sddl, user) {
		return "the directory is writable by another user, or its permissions cannot be read"
	}

	return ""
}

// currentUserSID returns the SID string of the user of this process.
func currentUserSID() (string, error) {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return "", fmt.Errorf("versions: process token: %w", err)
	}
	defer func() { _ = token.Close() }()

	user, err := token.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("versions: token user: %w", err)
	}

	sid, err := user.User.Sid.String()
	if err != nil {
		return "", fmt.Errorf("versions: user SID: %w", err)
	}

	return sid, nil
}

func advapi32(name string) *syscall.LazyProc { return syscall.NewLazyDLL("advapi32.dll").NewProc(name) }

// fileSDDL returns the owner and DACL of the file or directory at path as
// SDDL, through the Win32 security functions of the standard library's
// syscall package (no cgo, no new module).
func fileSDDL(path string) (string, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return "", fmt.Errorf("versions: path: %w", err)
	}

	var sd uintptr
	if r, _, _ := advapi32("GetNamedSecurityInfoW").Call(uintptr(unsafe.Pointer(name)), seFileObject, ownerAndDACL, 0, 0, 0, 0, uintptr(unsafe.Pointer(&sd))); r != 0 { //nolint:gosec // G103: Win32 pointer arguments
		return "", fmt.Errorf("versions: GetNamedSecurityInfoW: %w", syscall.Errno(r))
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(sd)) }()

	var text *uint16
	var length uint32
	if r, _, e := advapi32("ConvertSecurityDescriptorToStringSecurityDescriptorW").Call(sd, sddlRevision1, ownerAndDACL, uintptr(unsafe.Pointer(&text)), uintptr(unsafe.Pointer(&length))); r == 0 { //nolint:gosec // G103: Win32 pointer arguments
		return "", fmt.Errorf("versions: security descriptor: %w", e)
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(uintptr(unsafe.Pointer(text)))) }() //nolint:gosec // G103: Win32 pointer arguments

	return syscall.UTF16ToString(unsafe.Slice(text, length)), nil //nolint:gosec // G103: the descriptor text LocalAlloc returned, of the reported length
}
