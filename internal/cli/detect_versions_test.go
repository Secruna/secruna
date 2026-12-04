// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// versionsResult is the part of the result that --detect-versions changes.
type versionsResult struct {
	Inventory struct {
		Clients []struct {
			Client        string `json:"client"`
			Version       string `json:"version"`
			VersionSource string `json:"version_source"`
		} `json:"clients"`
	} `json:"inventory"`

	Diagnostics []struct {
		Code    string `json:"code"`
		Class   string `json:"class"`
		Message string `json:"message"`
	} `json:"diagnostics"`
	Run struct {
		Executed []string `json:"executed"`
		Flags    []string `json:"flags"`
	} `json:"run"`
}

// scanWithPath runs secruna scan with only PATH and HOME in its
// environment and decodes the JSON result.
func scanWithPath(t *testing.T, bin, dir, path string, args ...string) versionsResult {
	t.Helper()

	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(t.Context(), bin, append([]string{"scan", "--output", "json", "--fail-on", "none"}, args...)...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + path, "HOME=" + t.TempDir()}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("run: %v", err)
		}

		t.Fatalf("exit code %d; stderr:\n%s", ee.ExitCode(), stderr.String())
	}

	var r versionsResult
	if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
		t.Fatalf("output is not a JSON result: %v\n%s", err, stdout.String())
	}

	return r
}

// script writes an executable shell script.
func script(t *testing.T, path, body string) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
}

// TestDetectVersionsEndToEnd covers criteria 1, 2 and 4 through the
// binary: without the flag nothing runs; with it, a fake claude inside the
// scanned repository that comes first in PATH is not run and a diagnostic
// says why; a trusted fake outside it is run and listed in run.executed
// with its absolute path.
func TestDetectVersionsEndToEnd(t *testing.T) {
	bin := buildBinary(t)
	work := t.TempDir()
	repo := filepath.Join(work, "repo")
	gitRepo(t, repo, "versions")
	if err := os.MkdirAll(filepath.Join(repo, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".claude", "settings.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	planted := filepath.Join(repo, "bin")
	sentinel := filepath.Join(work, "sentinel")
	script(t, filepath.Join(planted, "claude"), ": > '"+sentinel+"'\necho 9.9.9\n")

	trusted := t.TempDir()
	script(t, filepath.Join(trusted, "claude"), "echo '2.0.14 (Claude Code)'\n")

	noSentinel := func(t *testing.T) {
		t.Helper()

		if _, err := os.Stat(sentinel); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the fake claude inside the scanned repository was executed (sentinel: %v)", err)
		}
	}

	t.Run("without the flag nothing runs", func(t *testing.T) {
		r := scanWithPath(t, bin, work, planted+string(os.PathListSeparator)+trusted, repo)

		noSentinel(t)

		if len(r.Run.Executed) != 0 || slices.Contains(r.Run.Flags, "--detect-versions") {
			t.Errorf("run = %+v, want nothing executed and no --detect-versions", r.Run)
		}
	})

	t.Run("planted claude is refused", func(t *testing.T) {
		r := scanWithPath(t, bin, work, planted+string(os.PathListSeparator)+trusted, repo, "--detect-versions")

		noSentinel(t)

		if len(r.Run.Executed) != 0 {
			t.Errorf("executed = %q, want nothing", r.Run.Executed)
		}

		if !slices.ContainsFunc(r.Diagnostics, func(d struct {
			Code    string `json:"code"`
			Class   string `json:"class"`
			Message string `json:"message"`
		},
		) bool {
			return d.Code == "binary_untrusted_location" && d.Class == "warning"
		}) {
			t.Errorf("diagnostics = %+v, want binary_untrusted_location", r.Diagnostics)
		}
	})

	t.Run("trusted claude is run and recorded", func(t *testing.T) {
		r := scanWithPath(t, bin, work, trusted, repo, "--detect-versions")

		abs, err := filepath.EvalSymlinks(filepath.Join(trusted, "claude"))
		if err != nil {
			t.Fatal(err)
		}

		if diff := cmp.Diff([]string{abs + " --version"}, r.Run.Executed); diff != "" {
			t.Errorf("run.executed (-want +got):\n%s", diff)
		}

		if !slices.ContainsFunc(r.Inventory.Clients, func(c struct {
			Client        string `json:"client"`
			Version       string `json:"version"`
			VersionSource string `json:"version_source"`
		},
		) bool {
			return c.Client == "claude-code" && c.Version == "2.0.14" && c.VersionSource == "detect_versions"
		}) {
			t.Errorf("client version missing from inventory: %+v", r.Inventory)
		}
		if !slices.Contains(r.Run.Flags, "--detect-versions") {
			t.Errorf("run.flags = %q, want --detect-versions", r.Run.Flags)
		}
	})
}
