// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package managed

import (
	"errors"
	"strings"
	"syscall"
	"testing"
)

// The tests of this file read the registry of the Windows host they run on. They write nothing to it: a policy key
// under HKLM needs an administrator and would configure the host.

// TestWindowsPolicyParentIsAdminOnly: the security functions return the owner and access list of the real
// SOFTWARE\Policies key, and the trust rule accepts it; otherwise no managed configuration could be trusted.
func TestWindowsPolicyParentIsAdminOnly(t *testing.T) {
	sddl, err := keySDDL(registryObjectRoot + policyGrandparent)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sddl, "O:") || !strings.Contains(sddl, "D:") || !adminOnly(sddl) {
		t.Errorf("SOFTWARE\\Policies is not administrator-only: %q", sddl)
	}
	if _, err := keySDDL(registryObjectRoot + `SOFTWARE\Policies\Secruna-absent-key`); err == nil {
		t.Error("a missing key has a security descriptor")
	}
}

// TestWindowsQueryValue reads a string, a DWORD and a missing value that every supported Windows version has or lacks.
func TestWindowsQueryValue(t *testing.T) {
	path, err := syscall.UTF16PtrFromString(`SOFTWARE\Microsoft\Windows NT\CurrentVersion`)
	if err != nil {
		t.Fatal(err)
	}
	var key syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, path, 0, syscall.KEY_READ|keyWOW6464Key, &key); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.RegCloseKey(key) }()
	if v, ok, err := queryValue(key, "ProductName"); err != nil || !ok || !strings.HasPrefix(v, "Windows") || strings.ContainsRune(v, 0) {
		t.Errorf("REG_SZ ProductName = %q, %t, %v", v, ok, err)
	}
	if v, ok, err := queryValue(key, "CurrentMajorVersionNumber"); err != nil || !ok || v != "10" {
		t.Errorf("REG_DWORD CurrentMajorVersionNumber = %q, %t, %v", v, ok, err)
	}
	if v, ok, err := queryValue(key, "secruna-absent-value"); err != nil || ok || v != "" {
		t.Errorf("missing value = %q, %t, %v", v, ok, err)
	}
}

// TestWindowsLoadFromHost: the policy key of a host that is not managed is absent; on a managed host the loader gives
// some other state and never a configuration it does not trust.
func TestWindowsLoadFromHost(t *testing.T) {
	r := Load(t.Context(), Options{GOOS: "windows"})
	if r.Source != registryKey {
		t.Errorf("source %q", r.Source)
	}
	if r.State != StateTrusted && (r.Config.ControlURL != "" || r.Config.EnrolmentToken != "") {
		t.Errorf("state %s carries a configuration", r.State)
	}
	path, err := syscall.UTF16PtrFromString(policyKey)
	if err != nil {
		t.Fatal(err)
	}
	var key syscall.Handle
	err = syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, path, 0, syscall.KEY_READ|keyWOW6464Key, &key)
	if err == nil {
		_ = syscall.RegCloseKey(key)
	}
	if missing := errors.Is(err, errorFileNotFound); missing != (r.State == StateAbsent) {
		t.Errorf("key missing %t, state %s", missing, r.State)
	}
}
