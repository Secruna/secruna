// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// icaclsEntries runs icacls on path and returns its access entries, one per line, without the path prefix of the
// first line and without the summary line, in lower case: account names are case-insensitive.
func icaclsEntries(t *testing.T, path string) []string {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "icacls.exe", path).CombinedOutput()
	if err != nil {
		t.Fatalf("icacls %s: %v\n%s", path, err, out)
	}
	var entries []string
	for i, line := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		if i == 0 {
			line = strings.TrimPrefix(line, path)
		}
		line = strings.TrimSpace(line)
		if line == "" {
			break // the blank line before the summary
		}
		entries = append(entries, strings.ToLower(line))
	}
	return entries
}

// currentAccount is DOMAIN\user of the process token in lower case, as icacls prints it.
func currentAccount(t *testing.T) string {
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
	account, domain, _, err := u.User.Sid.LookupAccount("")
	if err != nil {
		t.Fatal(err)
	}
	return strings.ToLower(domain + `\` + account)
}

// TestSaveDeviceRestrictsHomeToUser (guard-runtime §16, FR-5.17): enrolment leaves SECRUNA_HOME with an access
// list that names the current user only, with inheritance from %USERPROFILE% removed, and the files written below
// it inherit that single entry. Checked through the output of icacls, as on a user's machine.
func TestSaveDeviceRestrictsHomeToUser(t *testing.T) {
	home := filepath.Join(t.TempDir(), ".secruna")
	d := deviceFixture(t)
	if err := SaveDevice(t.Context(), home, d); err != nil {
		t.Fatal(err)
	}
	// The restriction must not lock its own user out: the record is replaced and new state is written below it.
	d.Label = "acme-2"
	if err := SaveDevice(t.Context(), home, d); err != nil {
		t.Fatalf("second save after the restriction: %v", err)
	}
	if got, err := ReadDevice(t.Context(), home); err != nil || got.Label != "acme-2" {
		t.Fatalf("record after the second save: label %q, %v", got.Label, err)
	}
	state := filepath.Join(home, "state", "scan-queue")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatalf("directory after the restriction: %v", err)
	}
	item := filepath.Join(state, "item")
	for _, content := range []string{"first", "second"} {
		if err := os.WriteFile(item, []byte(content), 0o600); err != nil {
			t.Fatalf("%s write after the restriction: %v", content, err)
		}
	}

	user := currentAccount(t)
	for _, tc := range []struct{ path, rights string }{
		{home, "(oi)(ci)(f)"},
		{filepath.Join(home, "control"), "(i)(oi)(ci)(f)"},
		{filepath.Join(home, "control", "device.json"), "(i)(f)"},
		{state, "(i)(oi)(ci)(f)"},
		{item, "(i)(f)"},
	} {
		if diff := cmp.Diff([]string{user + ":" + tc.rights}, icaclsEntries(t, tc.path)); diff != "" {
			t.Errorf("icacls of %s (-want +got):\n%s", tc.path, diff)
		}
	}
}
