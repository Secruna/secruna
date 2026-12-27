// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"errors"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/pkg/schema"
)

// machinePathsArg lets TestWindowsPathsFixtureMachine write its fixture to the
// system drive: go test ./internal/cli -args machine-paths. Only the hosted
// Windows runner passes it, never a developer machine.
const machinePathsArg = "machine-paths"

// machineFindings are the findings of the machine-wide fixture, as "rule path".
func machineFindings() []string {
	return []string{
		"SCN-104 C:/Program Files/ClaudeCode/managed-settings.d/10-acme.json",
		"SCN-104 C:/Program Files/ClaudeCode/managed-settings.json",
		"SCN-504 C:/Program Files/ClaudeCode/managed-mcp.json",
		"SCN-504 C:/ProgramData/gemini-cli/settings.json",
		"SCN-701 C:/Program Files/GitHubCopilot/managed-settings.json",
		"SCN-701 C:/ProgramData/Cursor/hooks.json",
		"SCN-701 C:/ProgramData/GitHub/Copilot/policy.d/10-acme.json",
		"SCN-701 C:/ProgramData/OpenAI/Codex/hooks.json",
		"SCN-705 C:/Program Files/GitHubCopilot/managed-settings.json",
		"SCN-705 C:/ProgramData/Cursor/hooks.json",
		"SCN-705 C:/ProgramData/GitHub/Copilot/policy.d/10-acme.json",
		"SCN-705 C:/ProgramData/OpenAI/Codex/hooks.json",
	}
}

// TestWindowsPathsFixtureMachine scans the machine-wide Windows locations
// (C:\Program Files, C:\ProgramData) of windows-paths/machine. "relocated" runs
// on every operating system: the files lie in a temporary directory that stands
// for the drive, so on Windows they are read from its own file system. "installed"
// runs only on Windows with machinePathsArg: the files are copied to their real
// places and the built binary scans them (FR-2.12).
func TestWindowsPathsFixtureMachine(t *testing.T) {
	src := filepath.Join(windowsPathsDir, "machine")

	t.Run("relocated", func(t *testing.T) {
		dir := t.TempDir()
		copyFixtureTree(t, src, dir)
		drive := os.DirFS(dir)

		requireWindowsRows(t, drive, func(b discover.Base) bool { return b == discover.BaseSystem })
		checkMachineFindings(t, scanWindowsUser(t, drive, "windows", windowsHome, nil))
	})

	if runtime.GOOS != "windows" || !slices.Contains(flag.Args(), machinePathsArg) {
		return
	}

	t.Run("installed", func(t *testing.T) {
		bin := buildBinary(t)
		installMachineFixture(t, filepath.Join(src, "C"), `C:\`)

		work := t.TempDir()
		env := []string{"TMP=" + work, "TEMP=" + work, "USERPROFILE=" + work}
		args := []string{"scan", "--scope", "user", "--min-severity", "info", "--fail-on", "none", "--output", "json"}
		res := decodeSmoke(t, "--scope user", runSmoke(t, bin, work, env, args...), 0)
		checkMachineFindings(t, res)

		// No rule reports a value of this file: only the inventory shows that it was read.
		if p := "C:/ProgramData/OpenAI/Codex/requirements.toml"; !inventoryFiles(t, res)[p] {
			t.Errorf("%s is not in the inventory: discovery did not read this location", p)
		}
	})
}

// checkMachineFindings compares the findings of res at machine-wide locations
// with machineFindings.
func checkMachineFindings(t *testing.T, res schema.Result) {
	t.Helper()

	var got []string

	for _, f := range res.Findings {
		if strings.HasPrefix(f.Location.Path, "C:/Program") {
			got = append(got, f.RuleID+" "+f.Location.Path)
		}
	}

	slices.Sort(got)

	if diff := cmp.Diff(machineFindings(), got); diff != "" {
		t.Errorf("findings of the machine-wide fixture (-want +got):\n%s", diff)
	}
}

// installMachineFixture copies src to dst and removes at the end of the test
// exactly what it created. It never replaces a file: one that exists belongs to
// the machine and fails the test.
func installMachineFixture(t *testing.T, src, dst string) {
	t.Helper()

	in := os.DirFS(src)

	err := fs.WalkDir(in, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == "." {
			return err
		}

		target := filepath.Join(dst, filepath.FromSlash(p))

		if d.IsDir() {
			if err := os.Mkdir(target, 0o750); errors.Is(err, fs.ErrExist) {
				return nil
			} else if err != nil {
				return err
			}
		} else {
			data, err := fs.ReadFile(in, p)
			if err != nil {
				return err
			}

			f, err := os.OpenFile(filepath.Clean(target), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return err
			}

			_, err = f.Write(data)
			if err := errors.Join(err, f.Close()); err != nil {
				return errors.Join(err, os.Remove(target))
			}
		}

		// Cleanups run last in, first out: files before their directory.
		t.Cleanup(func() {
			if err := os.Remove(target); err != nil {
				t.Errorf("remove the installed fixture: %v", err)
			}
		})

		return nil
	})
	if err != nil {
		t.Fatalf("install the machine-wide fixture: %v", err)
	}
}

// TestInstallMachineFixture: the installation leaves nothing of its own behind,
// keeps directories that were there and never replaces a file.
func TestInstallMachineFixture(t *testing.T) {
	src, dst := filepath.Join(windowsPathsDir, "machine", "C"), t.TempDir()
	settings := filepath.Join("Program Files", "ClaudeCode", "managed-settings.json")

	if err := os.Mkdir(filepath.Join(dst, "ProgramData"), 0o750); err != nil {
		t.Fatal(err)
	}

	t.Run("installed", func(t *testing.T) {
		installMachineFixture(t, src, dst)

		if _, err := os.Stat(filepath.Join(dst, settings)); err != nil {
			t.Error(err)
		}
	})

	left, err := fs.Glob(os.DirFS(dst), "*")
	if err != nil {
		t.Fatal(err)
	}

	if diff := cmp.Diff([]string{"ProgramData"}, left); diff != "" {
		t.Errorf("left after the test (-want +got):\n%s", diff)
	}
}

// TestWindowsMachineStepRequired: the Windows job of platforms.yml runs the
// "installed" part of TestWindowsPathsFixtureMachine in a step that cannot be
// skipped or fail without failing the job, and demands its PASS line. That part
// runs nowhere else, so no other run would show that it is gone (NFR-0.3).
func TestWindowsMachineStepRequired(t *testing.T) {
	workflow, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "platforms.yml"))
	if err != nil {
		t.Fatal(err)
	}

	workflow = bytes.ReplaceAll(workflow, []byte("\r\n"), []byte("\n")) // a Windows checkout may convert line ends

	_, job, ok := strings.Cut(string(workflow), "\n  windows:\n")
	if !ok {
		t.Fatal("platforms.yml has no job windows")
	}

	if next := regexp.MustCompile(`(?m)^  \w+:$`).FindStringIndex(job); next != nil {
		job = job[:next[0]]
	}

	_, step, ok := strings.Cut(job, "\n      - name: \"Scan: machine-wide locations on the system drive (required)\"\n")
	if !ok {
		t.Fatal("the Windows job has no step for the machine-wide locations")
	}

	step, _, _ = strings.Cut(step, "\n      - ")

	for _, want := range []string{
		"          set -euo pipefail\n",
		"          go test -count=1 -v -run '^TestWindowsPathsFixtureMachine$' ./internal/cli -args machine-paths ",
		"          if ! grep -qE '^ +--- PASS: TestWindowsPathsFixtureMachine/installed \\(' \"$log\"; then\n",
		"            exit 1\n",
	} {
		if !strings.Contains(step, want) {
			t.Errorf("the step for the machine-wide locations lacks %q", want)
		}
	}

	if m := regexp.MustCompile(`(?m)^        (if|continue-on-error):.*$`).FindString(step); m != "" {
		t.Errorf("the step for the machine-wide locations is conditional or tolerates a failure: %q", m)
	}
}
