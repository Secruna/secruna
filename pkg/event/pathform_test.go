// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package event

import "testing"

// TestPathForm is the path form of the hashed record (guard-runtime §8.4): a path inside the
// repository root is relative to it (the root itself is "."), a path under the home directory
// starts with "~", and any other path stays as it is.
func TestPathForm(t *testing.T) {
	const home, repo = "/home/alice", "/home/alice/src/acme-app"

	for _, tc := range []struct {
		name, home, repo, path, want string
	}{
		{"repository root", home, repo, repo, "."},
		{"inside the repository", home, repo, repo + "/cmd/app/main.go", "cmd/app/main.go"},
		{"unclean path inside the repository", home, repo, repo + "/cmd/../go.mod", "go.mod"},
		{"home itself", home, repo, home, "~"},
		{"under the home directory", home, repo, home + "/.aws/credentials", "~/.aws/credentials"},
		{"sibling of the repository", home, repo, home + "/src/acme-app2/x", "~/src/acme-app2/x"},
		{"name that only starts like home", home, repo, "/home/alice2/x", "/home/alice2/x"},
		{"outside the home directory", home, repo, "/etc/hosts", "/etc/hosts"},
		{"repository outside home", home, "/srv/acme", "/srv/acme/a.txt", "a.txt"},
		{"no repository", home, "", home + "/notes", "~/notes"},
		{"no home", "", "", "/home/alice/notes", "/home/alice/notes"},
		{"relative path stays", home, repo, "a/b", "a/b"},
		{"empty stays empty", home, repo, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := PathForm(tc.home, tc.repo, tc.path); got != tc.want {
				t.Errorf("PathForm(%q, %q, %q) = %q, want %q", tc.home, tc.repo, tc.path, got, tc.want)
			}
		})
	}
}
