// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package apply

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

const daclSecurityInformation = 0x4

// sddlDACL returns the DACL of path in SDDL form, for example "D:PAI(A;OICI;FA;;;S-1-5-21-…)".
func sddlDACL(t *testing.T, path string) string {
	t.Helper()
	advapi := syscall.NewLazyDLL("advapi32.dll")
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	var sd uintptr
	r, _, _ := advapi.NewProc("GetNamedSecurityInfoW").Call(uintptr(unsafe.Pointer(name)), seFileObject, daclSecurityInformation, 0, 0, 0, 0, uintptr(unsafe.Pointer(&sd))) //nolint:gosec // G103: Win32 pointer arguments
	if r != 0 {
		t.Fatalf("GetNamedSecurityInfoW: %d", r)
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(sd)) }()
	var str *uint16
	if r, _, e := advapi.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW").Call(sd, sddlRevision1, daclSecurityInformation,
		uintptr(unsafe.Pointer(&str)), 0); r == 0 { //nolint:gosec // G103: Win32 pointer arguments
		t.Fatalf("ConvertSecurityDescriptorToStringSecurityDescriptorW: %v", e)
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(unsafe.Pointer(str))) }() //nolint:gosec // G103: LocalFree of a Win32 buffer
	n := 0
	for *(*uint16)(unsafe.Add(unsafe.Pointer(str), 2*n)) != 0 { //nolint:gosec // G103: walk to the NUL of a Win32 string
		n++
	}
	return syscall.UTF16ToString(unsafe.Slice(str, n)) //nolint:gosec // G103: the n characters before the NUL
}

func currentSID(t *testing.T) *syscall.SID {
	t.Helper()
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = token.Close() }()
	u, err := token.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	text, err := u.User.Sid.String()
	if err != nil {
		t.Fatal(err)
	}
	sid, err := syscall.StringToSid(text) // a copy that outlives the token buffer
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

// equalSID reports whether the trustee of an ACE, a SID string or an SDDL alias such as "LA" (the built-in
// Administrator, the user of a hosted Windows runner), is sid. ConvertStringSidToSidW accepts both forms.
func equalSID(trustee string, sid *syscall.SID) bool {
	other, err := syscall.StringToSid(trustee)
	if err != nil {
		return false
	}
	r, _, _ := syscall.NewLazyDLL("advapi32.dll").NewProc("EqualSid").Call(uintptr(unsafe.Pointer(other)), uintptr(unsafe.Pointer(sid))) //nolint:gosec // G103: Win32 pointer arguments
	return r != 0
}

var aceRE = regexp.MustCompile(`\(([^)]*)\)`)

// onlyUser checks that every ACE of dacl allows access to sid and nothing else. The trustee is compared as a SID,
// not as text: SDDL writes well-known accounts as aliases.
func onlyUser(t *testing.T, what, dacl string, sid *syscall.SID) {
	t.Helper()
	aces := aceRE.FindAllStringSubmatch(dacl, -1)
	if len(aces) == 0 {
		t.Fatalf("%s: no ACE in %q; the user has no access", what, dacl)
	}
	for _, ace := range aces {
		f := strings.Split(ace[1], ";")
		if len(f) < 6 || f[0] != "A" || !equalSID(f[5], sid) {
			t.Errorf("%s: ACE %q is not an allow ACE for the current user (DACL %q)", what, ace[0], dacl)
		}
	}
}

// TestEqualSIDAlias: the comparison of onlyUser accepts an SDDL alias for the same account and refuses
// another account, so a DACL that also grants Everyone ("WD") still fails.
func TestEqualSIDAlias(t *testing.T) {
	admin, err := syscall.StringToSid("LA")
	if err != nil {
		t.Fatal(err)
	}
	text, err := admin.String()
	if err != nil {
		t.Fatal(err)
	}
	if !equalSID("LA", admin) || !equalSID(text, admin) {
		t.Errorf("the alias LA and its SID %s do not compare equal", text)
	}
	if equalSID("WD", admin) || equalSID("not-a-sid", admin) {
		t.Error("another account or an unparsable trustee compared equal")
	}
}

// TestRestrictHomeACL (guard-runtime §16, NFR-3.7): after
// restrictToUser, SECRUNA_HOME has a protected DACL (inheritance removed) that grants only the
// current user, and a file written under it afterwards grants only the user too.
func TestRestrictHomeACL(t *testing.T) {
	home := filepath.Join(t.TempDir(), ".secruna")
	if err := os.MkdirAll(filepath.Join(home, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := restrictToUser(home); err != nil {
		t.Fatalf("restrictToUser: %v", err)
	}
	sid := currentSID(t)

	dir := sddlDACL(t, home)
	if !strings.HasPrefix(dir, "D:P") {
		t.Errorf("home DACL %q is not protected: inheritance was not removed", dir)
	}
	onlyUser(t, "home", dir, sid)

	file := filepath.Join(home, "state", "applied.json")
	if err := atomicWrite(file, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	onlyUser(t, "file", sddlDACL(t, file), sid)
	onlyUser(t, "existing subdirectory", sddlDACL(t, filepath.Join(home, "state")), sid)
}

// TestRestrictHomeACLRefusesMissing: a home that does not exist is an error, never a silent
// success (fail closed).
func TestRestrictHomeACLRefusesMissing(t *testing.T) {
	if err := restrictToUser(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("restrictToUser on a missing directory succeeded")
	}
}

// homeACLPlan exercises the transaction without the POSIX compiler paths in claudePlan.
func homeACLPlan(t *testing.T, f fixture) InstallPlan {
	t.Helper()
	return InstallPlan{
		Client: "claude-code", Scope: "user", Mode: "enforce",
		ClientVersion: claudeFloor(t), FailClosed: true,
		Files: []FilePlan{{
			Path: f.settings, Root: f.cfg, Format: "json", Strategy: "merge_json",
			Elements: []Element{{Path: []string{"requiredMinimumVersion"}, Value: json.RawMessage(`"2.1.295"`)}},
		}},
	}
}

// TestApplyProtectsHomeACL checks the production call to restrictToUser, including
// the lock and manifest created by Apply. Calling the helper directly cannot
// detect removal of that call from the transaction.
func TestApplyProtectsHomeACL(t *testing.T) {
	f := newFixture(t)
	// The home is %USERPROFILE%\.secruna as ResolveHome resolves it on Windows.
	env := map[string]string{"USERPROFILE": filepath.Join(f.dir, "user"), "USERNAME": "alice"}
	home, err := ResolveHome(Identity{GOOS: "windows", Euid: -1, Getenv: func(k string) string { return env[k] }})
	if err != nil || home.Dir != f.home {
		t.Fatalf("home = %+v, %v; want %s", home, err, f.home)
	}
	result, err := Apply(t.Context(), f.options(), []InstallPlan{homeACLPlan(t, f)})
	if err != nil {
		t.Fatal(err)
	}
	if result.Changed != 1 || len(result.Manifest) == 0 {
		t.Fatal("apply did not write the client file and manifest")
	}
	sid := currentSID(t)
	if dacl := sddlDACL(t, f.home); !strings.HasPrefix(dacl, "D:P") {
		t.Fatalf("apply home DACL is not protected: %q", dacl)
	}
	for _, path := range []string{f.home, filepath.Join(f.home, "state"), filepath.Join(f.home, "state", "apply.lock"), f.manifestPath()} {
		onlyUser(t, "apply state", sddlDACL(t, path), sid)
	}
}

// TestApplyRefusesWhenACLFails: when the protected DACL cannot be set on the home, Apply refuses before it takes the
// lock or writes a client file or the manifest (fail closed, guard-runtime §16).
func TestApplyRefusesWhenACLFails(t *testing.T) {
	f := newFixture(t)
	original := readFile(t, f.settings)
	opt := f.options()
	var restricted string
	opt.restrict = func(dir string) error { restricted = dir; return errors.New("injected SetNamedSecurityInfoW failure") }
	_, err := Apply(t.Context(), opt, []InstallPlan{homeACLPlan(t, f)})
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "home directory rights") {
		t.Fatalf("err = %v, want a refusal naming the home directory rights", err)
	}
	if restricted != f.home {
		t.Errorf("restricted %q, want the home %q", restricted, f.home)
	}
	if !bytes.Equal(original, readFile(t, f.settings)) {
		t.Error("a refused apply changed the client file")
	}
	for _, p := range []string{f.home, filepath.Join(f.home, "state"), f.manifestPath(), filepath.Join(f.home, "state", "apply.lock")} {
		if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("a refused apply wrote %s: %v", p, err)
		}
	}
}
