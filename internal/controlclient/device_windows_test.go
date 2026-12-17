// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"crypto/ed25519"
	"encoding/base64"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// icaclsEntries runs icacls on path and returns its access entries, one per line, without the path prefix of the
// first line and without the summary line, in lower case.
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
		entries = append(entries, strings.ToLower(line)) // account names are case-insensitive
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
	pub, _ := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	if err := SaveDevice(t.Context(), home, Device{
		Schema: "secruna.device/v1", DeviceID: "dev_01jd3m9x7k2q4w8e6r5t1y0v9z", OrgID: "org_01jcz8p4m2n6q8r0s2t4v6w8x0", OrgName: "acme",
		User: "Alice", ControlURL: "https://control.example.com", KeyStorage: "os", PublicKey: base64.StdEncoding.EncodeToString(pub),
		Keyset: syncVectors(t)["BV-01"].KeySet, Label: "acme", SyncTimer: "declined", EnrolledAt: "2026-11-22T14:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	user := currentAccount(t)

	if diff := cmp.Diff([]string{user + ":(OI)(CI)(F)"}, icaclsEntries(t, home)); diff != "" {
		t.Errorf("icacls of SECRUNA_HOME (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{user + ":(I)(F)"}, icaclsEntries(t, filepath.Join(home, "control", "device.json"))); diff != "" {
		t.Errorf("icacls of control/device.json (-want +got):\n%s", diff)
	}
}
