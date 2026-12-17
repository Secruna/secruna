// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package managed

import (
	"context"
	"encoding/binary"
	"errors"
	"io/fs"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	seRegistryKey      = 4   // SE_OBJECT_TYPE SE_REGISTRY_KEY
	ownerAndDACL       = 0x5 // OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
	sddlRevision1      = 1
	regSZ, regDWORD    = 1, 4
	regMultiSZ         = 7
	maxValueBytes      = 8 << 10
	errorFileNotFound  = syscall.ERROR_FILE_NOT_FOUND
	keyWOW6464Key      = 0x0100 // KEY_WOW64_64KEY
	policyKey          = `SOFTWARE\Policies\Secruna\CLI`
	policyParentKey    = `SOFTWARE\Policies\Secruna`
	policyGrandparent  = `SOFTWARE\Policies`
	registryObjectRoot = `MACHINE\`
)

// winRegistry reads the policy key through the Win32 registry and security functions of the standard library's
// syscall package (no cgo, no new module).
type winRegistry struct{}

func systemRegistry() Registry { return winRegistry{} }

func (winRegistry) Read(ctx context.Context) (map[string]string, []string, error) {
	path, err := syscall.UTF16PtrFromString(policyKey)
	if err != nil {
		return nil, nil, err
	}
	var key syscall.Handle
	if err = syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, path, 0, syscall.KEY_READ|keyWOW6464Key, &key); errors.Is(err, errorFileNotFound) {
		return nil, nil, fs.ErrNotExist
	} else if err != nil {
		return nil, nil, err
	}
	defer func() { _ = syscall.RegCloseKey(key) }()
	values := map[string]string{}
	for _, name := range []string{"control_url", "enrolment_token", "device_label", "asserted_user", "guard_clients", "lock_settings", "allow_logout"} {
		v, ok, err := queryValue(key, name)
		if err != nil {
			return nil, nil, err
		}
		if ok {
			values[name] = v
		}
	}
	var descriptors []string
	for _, k := range []string{policyKey, policyParentKey, policyGrandparent} {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		s, err := keySDDL(registryObjectRoot + k)
		if err != nil {
			return nil, nil, err
		}
		descriptors = append(descriptors, s)
	}
	return values, descriptors, nil
}

// queryValue reads one value of at most 8 KiB: a string, a DWORD in decimal form or a multi-string joined with commas.
func queryValue(key syscall.Handle, name string) (string, bool, error) {
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", false, err
	}
	buf := make([]byte, maxValueBytes)
	var typ uint32
	size := uint32(len(buf))
	if err = syscall.RegQueryValueEx(key, n, nil, &typ, &buf[0], &size); errors.Is(err, errorFileNotFound) {
		return "", false, nil
	} else if err != nil {
		return "", false, err
	}
	buf = buf[:size]
	switch typ {
	case regDWORD:
		if size != 4 {
			return "", false, errors.New("managed: invalid DWORD value")
		}
		return strconv.FormatUint(uint64(binary.LittleEndian.Uint32(buf)), 10), true, nil
	case regSZ, regMultiSZ:
		u := make([]uint16, size/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(buf[2*i:])
		}
		return strings.Join(strings.Split(strings.TrimRight(string(utf16.Decode(u)), "\x00"), "\x00"), ","), true, nil
	}
	return "", false, errors.New("managed: unsupported value type")
}

func advapi32(name string) *syscall.LazyProc { return syscall.NewLazyDLL("advapi32.dll").NewProc(name) }

// keySDDL returns the owner and DACL of a registry key as SDDL.
func keySDDL(object string) (string, error) {
	name, err := syscall.UTF16PtrFromString(object)
	if err != nil {
		return "", err
	}
	var sd uintptr
	if r, _, _ := advapi32("GetNamedSecurityInfoW").Call(uintptr(unsafe.Pointer(name)), seRegistryKey, ownerAndDACL, 0, 0, 0, 0, uintptr(unsafe.Pointer(&sd))); r != 0 { //nolint:gosec // G103: Win32 pointer arguments
		return "", syscall.Errno(r)
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(sd)) }()
	var text *uint16
	var length uint32
	if r, _, e := advapi32("ConvertSecurityDescriptorToStringSecurityDescriptorW").Call(sd, sddlRevision1, ownerAndDACL, uintptr(unsafe.Pointer(&text)), uintptr(unsafe.Pointer(&length))); r == 0 { //nolint:gosec // G103: Win32 pointer arguments
		return "", e
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(uintptr(unsafe.Pointer(text)))) }() //nolint:gosec // G103: Win32 pointer arguments
	return syscall.UTF16ToString(unsafe.Slice(text, length)), nil
}
