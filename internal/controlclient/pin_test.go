// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoginSystemPin(t *testing.T) {
	const org = "org_00000000000000000000000001"
	for _, tc := range []struct {
		name, file, origin, org string
		want                    bool
	}{
		{"matching", "url: https://example.com\norg_id: " + org, "https://example.com", org, true},
		{"other URL", "url: https://example.com\norg_id: " + org, "https://other.example", org, false},
		{"other organisation", "url: https://example.com\norg_id: " + org, "https://example.com", "org_00000000000000000000000002", false},
		{"empty", "", "https://example.com", org, false},
		{"missing organisation", "url: https://example.com", "https://example.com", org, false},
		{"unknown field", "url: https://example.com\norg_id: " + org + "\nother: true", "https://example.com", org, false},
		{"duplicate", "url: https://example.com\nurl: https://other.example\norg_id: " + org, "https://example.com", org, false},
		{"oversize", strings.Repeat("x", 4097), "https://example.com", org, false},
		{"alias bomb", "url: &a [*a]\norg_id: " + org, "https://example.com", org, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := loginFixture(t)
			c.SystemFile = filepath.Join(t.TempDir(), "control.yaml")
			c.Origin, c.OrgID = tc.origin, tc.org
			if err := os.WriteFile(c.SystemFile, []byte(tc.file), 0o600); err != nil {
				t.Fatal(err)
			}
			calls := 0
			loginServer(t, &c, func(w http.ResponseWriter, _ int) { _, _ = io.WriteString(w, loginResult()) })
			transport := c.Transport
			c.Transport = loginTransportFunc(func(r *http.Request) (*http.Response, error) { calls++; return transport.RoundTrip(r) })
			_, err := Login(t.Context(), c)
			if (err == nil) != tc.want {
				t.Fatalf("accepted=%v want=%v", err == nil, tc.want)
			}
			if !tc.want && calls != 0 {
				t.Fatal("refused pin reached transport")
			}
		})
	}
}

func TestLoginPinnedResult(t *testing.T) {
	c, _ := loginFixture(t)
	c.SystemFile = filepath.Join(t.TempDir(), "control.yaml")
	if err := os.WriteFile(c.SystemFile, []byte("url: https://example.com\norg_id: org_00000000000000000000000002"), 0o600); err != nil {
		t.Fatal(err)
	}
	loginServer(t, &c, func(w http.ResponseWriter, _ int) { _, _ = io.WriteString(w, loginResult()) })
	if _, err := Login(t.Context(), c); err == nil {
		t.Fatal("foreign enrolment accepted")
	}
	c.SystemFile = t.TempDir()
	c.Transport = loginTransportFunc(func(*http.Request) (*http.Response, error) {
		t.Error("unreadable pin reached transport")
		return nil, errors.New("unexpected")
	})
	if _, err := Login(t.Context(), c); err == nil {
		t.Fatal("unreadable pin accepted")
	}
}

func TestPostEnrolmentSystemPin(t *testing.T) {
	const org = "org_00000000000000000000000001"
	const pin = "url: https://example.com\norg_id: " + org
	const result = `{"org_id":"` + org + `","control_url":"https://example.com"}`
	for _, tc := range []struct {
		name, file, origin, result string
		absent, directory, want    bool
		calls                      int
	}{
		{name: "matching", file: pin, origin: "https://example.com", result: result, want: true, calls: 1},
		{name: "other URL", file: pin, origin: "https://other.example", result: result},
		{name: "other organisation", file: pin, origin: "https://example.com", result: strings.ReplaceAll(result, org, "org_00000000000000000000000002"), calls: 1},
		{name: "other result URL", file: pin, origin: "https://example.com", result: strings.ReplaceAll(result, "example.com", "other.example"), calls: 1},
		{name: "missing organisation", file: pin, origin: "https://example.com", result: `{"control_url":"https://example.com"}`, calls: 1},
		{name: "invalid result", file: pin, origin: "https://example.com", result: `{"org_id":42}`, calls: 1},
		{name: "empty pin", origin: "https://example.com", result: result},
		{name: "invalid pin", file: "url: https://example.com", origin: "https://example.com", result: result},
		{name: "oversize pin", file: strings.Repeat("x", 4097), origin: "https://example.com", result: result},
		{name: "nonregular pin", directory: true, origin: "https://example.com", result: result},
		{name: "absent pin", absent: true, origin: "https://other.example", result: `{}`, want: true, calls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "control.yaml")
			if tc.directory {
				path = t.TempDir()
			} else if !tc.absent {
				if err := os.WriteFile(path, []byte(tc.file), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			transport := handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls++
				_, _ = io.WriteString(w, tc.result)
			})}
			body := TokenEnrolmentRequest{ClientID: "secruna-cli", KeyAlg: "ed25519", KeyStorage: "os_keychain", Label: "laptop", OS: "linux", OSVersion: "1", Arch: "amd64", Version: "0.1.0"}
			raw, status, err := postEnrolment(t.Context(), transport, tc.origin, body, path)
			if (err == nil) != tc.want || calls != tc.calls {
				t.Errorf("accepted=%v requests=%d; want accepted=%v requests=%d", err == nil, calls, tc.want, tc.calls)
			}
			if !tc.want && (raw != nil || status != 0) {
				t.Error("refused enrolment returned a usable response")
			}
			if tc.want && (string(raw) != tc.result || status != http.StatusOK) {
				t.Error("accepted enrolment did not preserve the response")
			}
		})
	}
}

func TestLoginFixtureIsolatesSystemPin(t *testing.T) {
	c, _ := loginFixture(t)
	if c.SystemFile == "" {
		t.Fatal("login fixture reads the host system pin")
	}
	if _, err := os.Lstat(c.SystemFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("login fixture must start with an absent pin")
	}
}

func TestLoginRejectsSymlinkPin(t *testing.T) {
	c, _ := loginFixture(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "target.yaml")
	if err := os.WriteFile(target, []byte("url: https://example.com\norg_id: org_00000000000000000000000001"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.SystemFile = filepath.Join(dir, "control.yaml")
	if err := os.Symlink(target, c.SystemFile); err != nil {
		t.Fatal(err)
	}
	c.Transport = loginTransportFunc(func(*http.Request) (*http.Response, error) {
		t.Error("symlink pin reached transport")
		return nil, errors.New("unexpected")
	})
	if _, err := Login(t.Context(), c); err == nil {
		t.Fatal("symlink pin accepted")
	}
}
