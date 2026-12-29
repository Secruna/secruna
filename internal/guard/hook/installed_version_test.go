// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"os"
	"path/filepath"
	"testing"
)

// TestInstalledVersion: the version comes only from an install of the same client, and an
// absent, unparsable or disagreeing manifest gives "", which matches no native_prompt row.
func TestInstalledVersion(t *testing.T) {
	cases := []struct {
		name, manifest, want string
	}{
		{"absent", "", ""},
		{"unparsable", `{"installs":`, ""},
		{"other client", `{"installs":[{"client":"cursor","client_version":"2.1.331"}]}`, ""},
		{"one install", `{"installs":[{"client":"claude-code","client_version":"2.1.331"}]}`, "2.1.331"},
		{"agreeing installs", `{"installs":[{"client":"claude-code","client_version":"2.1.331"},{"client":"claude-code","client_version":"2.1.331"}]}`, "2.1.331"},
		{"disagreeing installs", `{"installs":[{"client":"claude-code","client_version":"2.1.331"},{"client":"claude-code","client_version":"2.1.400"}]}`, ""},
		{"one without a version", `{"installs":[{"client":"claude-code","client_version":"2.1.331"},{"client":"claude-code"}]}`, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			home := privateDir(t)
			if c.manifest != "" {
				if err := os.MkdirAll(filepath.Join(home, "state"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(home, "state", "applied.json"), []byte(c.manifest), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if got := installedVersion(t.Context(), home, "claude-code"); got != c.want {
				t.Errorf("installedVersion = %q, want %q", got, c.want)
			}
		})
	}
}
