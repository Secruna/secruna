// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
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
	home := t.TempDir()
	cmd.Env = []string{"PATH=" + path, "HOME=" + home, "USERPROFILE=" + home}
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

// fakeClient writes a client program at path that creates the file sentinel
// when it is not "" and prints output: a shell script, or on Windows, which
// runs no script by its first line, path.exe built from Go source.
func fakeClient(t *testing.T, path, sentinel, output string) {
	t.Helper()

	if runtime.GOOS != "windows" {
		body := "printf '%s' '" + output + "'\n"
		if sentinel != "" {
			body = ": > '" + sentinel + "'\n" + body
		}
		script(t, path, body)
		return
	}

	src := t.TempDir()
	program := fmt.Sprintf("package main\n\nimport (\n\t\"fmt\"\n\t\"os\"\n)\n\nfunc main() {\n\tif s := %q; s != \"\" {\n\t\t_ = os.WriteFile(s, nil, 0o600)\n\t}\n\tfmt.Print(%q)\n}\n", sentinel, output)
	for name, data := range map[string]string{"go.mod": "module fake\n\ngo 1.24\n", "main.go": program} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", path+".exe", ".")
	cmd.Dir = src
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake client: %v\n%s", err, out)
	}
}

// TestDetectVersionsEndToEnd covers criteria 1, 2 and 4 through the
// binary: without the flag nothing runs; with it, a fake claude inside the
// scanned repository that comes first in PATH is not run and a diagnostic
// says why; a trusted fake outside it is run and listed in run.executed
// with its absolute path.
func TestDetectVersionsEndToEnd(t *testing.T) {
	bin := buildBinary(t)
	// Without links, so that the paths in PATH start with the root of the
	// scanned repository on every system: on macOS the temporary directory is
	// reached through one.
	work, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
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
	fakeClient(t, filepath.Join(planted, "claude"), sentinel, "9.9.9\n")

	trusted := t.TempDir()
	fakeClient(t, filepath.Join(trusted, "claude"), "", "2.0.14 (Claude Code)\n")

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

		name := "claude"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		abs, err := filepath.EvalSymlinks(filepath.Join(trusted, name))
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

	// A space ends an unquoted path when host paths are replaced, so the
	// rest of the path would stay in the message. A path under the root of the
	// scanned repository is written relative to it, which names no host path;
	// the same file reached through a link outside that root is not.
	t.Run("deterministic output hides a path with a space", func(t *testing.T) {
		spaced := filepath.Join(t.TempDir(), "Alice Tools", "bin")
		fakeClient(t, filepath.Join(spaced, "codex"), "", "no version here\n")
		inRepo := filepath.Join(repo, "my tools")
		fakeClient(t, filepath.Join(inRepo, "claude"), sentinel, "9.9.9\n")

		claudeAt := map[string]string{inRepo: "./my tools/claude"}
		if runtime.GOOS != "windows" { // a link needs a privilege there
			link := filepath.Join(t.TempDir(), "Bob Link")
			if err := os.Symlink(inRepo, link); err != nil {
				t.Fatal(err)
			}
			claudeAt[link] = "<absolute path>"
		}

		for dir, shown := range claudeAt {
			r := scanWithPath(t, bin, work, dir+string(os.PathListSeparator)+spaced, repo, "--detect-versions", "--deterministic")

			noSentinel(t)

			got := map[string]string{}
			for _, d := range r.Diagnostics {
				if d.Code == "binary_untrusted_location" || d.Code == "client_version_unknown" {
					got[d.Code] += strings.NewReplacer(`\`, "/", ".exe", "").Replace(d.Message)
				}
				for _, part := range []string{"Alice", "Bob", work} {
					if strings.Contains(d.Message, part) {
						t.Errorf("diagnostic %q names a part of a host path", d.Message)
					}
				}
			}
			want := map[string]string{
				"binary_untrusted_location": `claude at "` + shown + `" was not run: inside a scanned root or containment cannot be verified`,
				"client_version_unknown":    `codex at "<absolute path>" gave no version: its output is not a version`,
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("diagnostics (-want +got):\n%s", diff)
			}
		}
	})

	t.Run("deterministic output names no host path", func(t *testing.T) {
		codex := t.TempDir()
		fakeClient(t, filepath.Join(codex, "codex"), "", "codex-cli 0.1.0\n")

		r := scanWithPath(t, bin, work, planted+string(os.PathListSeparator)+codex, repo, "--detect-versions", "--deterministic")

		noSentinel(t)

		if diff := cmp.Diff([]string{"codex --version"}, r.Run.Executed); diff != "" {
			t.Errorf("run.executed (-want +got):\n%s", diff)
		}

		found := false
		for _, d := range r.Diagnostics {
			if strings.Contains(d.Message, work) || strings.Contains(d.Message, codex) {
				t.Errorf("diagnostic %q names a host path", d.Message)
			}
			found = found || d.Code == "binary_untrusted_location"
		}
		if !found {
			t.Errorf("diagnostics = %+v, want binary_untrusted_location", r.Diagnostics)
		}
	})
}
