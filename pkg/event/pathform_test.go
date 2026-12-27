// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package event

import (
	"runtime"
	"testing"
)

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

// TestPathFormLetterCase (SEC-152): with letter case ignored, as on macOS and Windows, a path is
// inside the repository or the home directory whatever the case of the shared part: the paths of
// an action are lower-case there, and the home directory of the account is not. The rest keeps
// its spelling. With letter case respected, another case is another directory.
func TestPathFormLetterCase(t *testing.T) {
	const home, repo = "/Users/Alice", "/Users/Alice/Src/Acme"

	for _, tc := range []struct {
		name, home, repo, path, ignored, respected string
	}{
		{"lower-case path under home", home, "", "/users/alice/notes", "~/notes", "/users/alice/notes"},
		{"home itself", home, "", "/users/ALICE", "~", "/users/ALICE"},
		{"the rest keeps its spelling", home, "", "/USERS/alice/Notes/Q3.md", "~/Notes/Q3.md", "/USERS/alice/Notes/Q3.md"},
		{"inside the repository", home, repo, "/users/alice/src/acme/Cmd", "Cmd", "/users/alice/src/acme/Cmd"},
		{"repository root", home, repo, "/users/alice/src/ACME", ".", "/users/alice/src/ACME"},
		{"sibling of the repository", home, repo, "/users/alice/src/acme2", "~/src/acme2", "/users/alice/src/acme2"},
		{"name that only starts like home", home, "", "/users/alice2/x", "/users/alice2/x", "/users/alice2/x"},
		{"parent of home", home, "", "/users", "/users", "/users"},
		{"name outside ASCII", "/Users/ZOË", "", "/users/zoë/x", "~/x", "/users/zoë/x"},
		{"lower case of another length", "/Users/Ⱥb", "", "/users/ⱥb/x", "~/x", "/users/ⱥb/x"},
		{"home is the root directory", "/", "", "/Etc/hosts", "~/Etc/hosts", "~/Etc/hosts"},
		{"same case", home, repo, repo + "/go.mod", "go.mod", "go.mod"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := pathForm(true, tc.home, tc.repo, tc.path); got != tc.ignored {
				t.Errorf("letter case ignored: %q, want %q", got, tc.ignored)
			}
			if got := pathForm(false, tc.home, tc.repo, tc.path); got != tc.respected {
				t.Errorf("letter case respected: %q, want %q", got, tc.respected)
			}
		})
	}

	want := "/users/alice/notes"
	if runtime.GOOS == "darwin" {
		want = "~/notes"
	}
	if got := PathForm(home, "", "/users/alice/notes"); got != want {
		t.Errorf("PathForm on %s = %q, want %q", runtime.GOOS, got, want)
	}
}
