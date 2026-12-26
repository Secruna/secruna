// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package keychain

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

const (
	credTypeGeneric         = 1
	credPersistLocalMachine = 2
	errorNotFound           = syscall.Errno(1168) // ERROR_NOT_FOUND
	maxBlob                 = 4 << 10
)

// credential is CREDENTIALW of wincred.h.
type credential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        syscall.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

// credManager is the Windows Credential Manager through the Win32 credential API, target
// "com.secruna.device:<device_id>" (guard-runtime §14.2).
type credManager struct{}

func platformBackend() Backend { return credManager{} }

// advapi finds a procedure of advapi32.dll. Package syscall uses this DLL itself and registers the name as a system
// DLL, so NewLazyDLL loads it from the System32 directory only, never from the program's or the current directory.
func advapi(name string) *syscall.LazyProc { return syscall.NewLazyDLL("advapi32.dll").NewProc(name) }

func (credManager) Set(_ context.Context, service, account, value string) error {
	target, err := syscall.UTF16PtrFromString(service + ":" + account)
	if err != nil {
		return fmt.Errorf("keychain: target: %w", err)
	}
	user, err := syscall.UTF16PtrFromString(account)
	if err != nil {
		return fmt.Errorf("keychain: account: %w", err)
	}
	blob := []byte(value)
	if len(blob) == 0 || len(blob) > maxBlob {
		return errors.New("keychain: invalid value size")
	}
	c := credential{
		Type: credTypeGeneric, TargetName: target, UserName: user, Persist: credPersistLocalMachine,
		CredentialBlobSize: uint32(len(blob)), CredentialBlob: &blob[0], //nolint:gosec // G115: at most maxBlob
	}
	// The pointer conversions stay in the Call argument lists, as package unsafe requires for system calls.
	if r, _, e := advapi("CredWriteW").Call(uintptr(unsafe.Pointer(&c)), 0); r == 0 { //nolint:gosec // G103: Win32 pointer argument
		return fmt.Errorf("keychain: CredWriteW: %w", e)
	}
	return nil
}

func (credManager) Get(_ context.Context, service, account string) (string, error) {
	target, err := syscall.UTF16PtrFromString(service + ":" + account)
	if err != nil {
		return "", fmt.Errorf("keychain: target: %w", err)
	}
	var c *credential
	if r, _, e := advapi("CredReadW").Call(uintptr(unsafe.Pointer(target)), credTypeGeneric, 0, uintptr(unsafe.Pointer(&c))); r == 0 { //nolint:gosec // G103: Win32 pointer arguments
		if errors.Is(e, errorNotFound) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("keychain: CredReadW: %w", e)
	}
	defer func() { _, _, _ = advapi("CredFree").Call(uintptr(unsafe.Pointer(c))) }() //nolint:gosec // G103: Win32 pointer argument
	if c.CredentialBlobSize == 0 || c.CredentialBlobSize > maxBlob {
		return "", errors.New("keychain: invalid credential size")
	}
	return string(unsafe.Slice(c.CredentialBlob, c.CredentialBlobSize)), nil //nolint:gosec // G103: the blob CredReadW returned, size checked
}

func (credManager) Delete(_ context.Context, service, account string) error {
	target, err := syscall.UTF16PtrFromString(service + ":" + account)
	if err != nil {
		return fmt.Errorf("keychain: target: %w", err)
	}
	if r, _, e := advapi("CredDeleteW").Call(uintptr(unsafe.Pointer(target)), credTypeGeneric, 0); r == 0 { //nolint:gosec // G103: Win32 pointer argument
		if errors.Is(e, errorNotFound) {
			return ErrNotFound
		}
		return fmt.Errorf("keychain: CredDeleteW: %w", e)
	}
	return nil
}
