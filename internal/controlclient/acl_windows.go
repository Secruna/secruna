// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package controlclient

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	seFileObject       = 1          // SE_OBJECT_TYPE SE_FILE_OBJECT
	sddlRevision1      = 1          // SDDL_REVISION_1
	daclSecurityInfo   = 0x4        // DACL_SECURITY_INFORMATION
	protectedDACLInfo  = 0x80000000 // PROTECTED_DACL_SECURITY_INFORMATION
	restrictDescriptor = "D:P(A;OICI;FA;;;%s)"
)

func advapi32(name string) *syscall.LazyProc { return syscall.NewLazyDLL("advapi32.dll").NewProc(name) }

// restrictHome gives SECRUNA_HOME a protected access list (inheritance from %USERPROFILE% removed) with one entry,
// full access for the current user, inherited by every file and directory below; SetNamedSecurityInfoW also applies
// it to existing children. It is the Windows form of mode 0700 (guard-runtime §16). Any failure is returned and the
// caller refuses to write enrolment state.
func restrictHome(dir string) error {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return fmt.Errorf("acl: process token: %w", err)
	}
	defer func() { _ = token.Close() }()
	user, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("acl: token user: %w", err)
	}
	sid, err := user.User.Sid.String()
	if err != nil {
		return fmt.Errorf("acl: user SID: %w", err)
	}
	sddl, err := syscall.UTF16PtrFromString(fmt.Sprintf(restrictDescriptor, sid))
	if err != nil {
		return fmt.Errorf("acl: descriptor: %w", err)
	}
	var sd uintptr
	if r, _, e := advapi32("ConvertStringSecurityDescriptorToSecurityDescriptorW").Call(
		uintptr(unsafe.Pointer(sddl)), sddlRevision1, uintptr(unsafe.Pointer(&sd)), 0); r == 0 { //nolint:gosec // G103: Win32 pointer arguments
		return fmt.Errorf("acl: descriptor: %w", e)
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(sd)) }()
	var present, defaulted int32
	var dacl uintptr
	r, _, e := advapi32("GetSecurityDescriptorDacl").Call(sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&dacl)), uintptr(unsafe.Pointer(&defaulted))) //nolint:gosec // G103: Win32 pointer arguments
	if r == 0 || present == 0 || dacl == 0 {
		return fmt.Errorf("acl: DACL of the descriptor: %w", e)
	}
	name, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return fmt.Errorf("acl: path: %w", err)
	}
	if r, _, _ := advapi32("SetNamedSecurityInfoW").Call(uintptr(unsafe.Pointer(name)), seFileObject, daclSecurityInfo|protectedDACLInfo, 0, 0, dacl, 0); r != 0 { //nolint:gosec // G103: Win32 pointer argument
		return fmt.Errorf("acl: SetNamedSecurityInfoW: %w", syscall.Errno(r))
	}
	return nil
}
