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
