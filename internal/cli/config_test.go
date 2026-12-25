// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/config"
)

// runConfig runs secruna with args under the home of the test and returns the exit code and
// both outputs.
func runConfig(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(context.Background(), args, &out, &errOut, Build{Version: "0.0.0-test"})
	return code, out.String(), errOut.String()
}

// TestConfigCommand is acceptance criteria 1 and 2: set, get and unset print the effective
// value with its source; an unknown key or value exits 2 and leaves the file unchanged.
func TestConfigCommand(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SECRUNA_HOME", home)
	path := filepath.Join(home, "config.yaml")

	if code, out, _ := runConfig(t, "config", "get", "control.scan_upload"); code != ExitOK || out != "on (default)\n" {
		t.Errorf("get before set: %d %q", code, out)
	}
	if code, out, errOut := runConfig(t, "config", "set", "control.scan_upload", "off"); code != ExitOK || out != "control.scan_upload: off (user)\n" {
		t.Errorf("set: %d %q %q", code, out, errOut)
	}
	if code, out, _ := runConfig(t, "config", "get", "control.scan_upload"); code != ExitOK || out != "off (user)\n" {
		t.Errorf("get after set: %d %q, want off (user)", code, out)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"config", "set", "control.nope", "1"},
		{"config", "set", "control.scan_upload", "maybe"},
		{"config", "get", "control.nope"},
		{"config", "unset", "control.nope"},
		{"config", "set", "control.scan_upload"},
		{"config", "get"},
		{"config", "list", "x"},
		{"config"},
		{"config", "frobnicate"},
	} {
		code, out, errOut := runConfig(t, args...)
		if code != ExitUsage || out != "" {
			t.Errorf("%v: exit %d, stdout %q, want exit 2 and no output", args, code, out)
		}
		if strings.Contains(errOut, "nope") || strings.Contains(errOut, "maybe") {
			t.Errorf("%v: stderr echoes the input: %q", args, errOut)
		}
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Errorf("a refused command changed the file:\n%s", cmp.Diff(string(before), string(after)))
	}

	code, out, _ := runConfig(t, "config", "list")
	want := "control.scan_upload: off (user)\nlog.detail: standard (default)\nlog.durability: normal (default)\nlog.retention_days: 30 (default)\n"
	if code != ExitOK || out != want {
		t.Errorf("list: %d\n%s", code, cmp.Diff(want, out))
	}
	if code, out, _ := runConfig(t, "config", "unset", "control.scan_upload"); code != ExitOK || out != "control.scan_upload: on (default)\n" {
		t.Errorf("unset: %d %q", code, out)
	}
	if code, out, _ := runConfig(t, "config", "get", "control.scan_upload"); code != ExitOK || out != "on (default)\n" {
		t.Errorf("get after unset: %d %q, want on (default)", code, out)
	}
}

// TestConfigInvalidFile: a configuration file that does not parse is an error (exit 3) for get,
// list and set, never a default, and is left unchanged.
func TestConfigInvalidFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SECRUNA_HOME", home)
	path := filepath.Join(home, "config.yaml")
	text := "control:\n  scan_upload: [\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"config", "get", "control.scan_upload"},
		{"config", "list"},
		{"config", "set", "log.detail", "full"},
		{"config", "unset", "log.detail"},
	} {
		code, out, errOut := runConfig(t, args...)
		if code != ExitInternal || out != "" || !strings.Contains(errOut, "config.yaml") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q; want exit 3 naming config.yaml", args, code, out, errOut)
		}
	}
	if data, _ := os.ReadFile(path); string(data) != text {
		t.Error("the invalid file was changed")
	}
}

func TestConfigHelpDescribesStoredPreferences(t *testing.T) {
	code, out, errOut := runConfig(t, "config", "--help")
	if code != ExitOK || errOut != "" || !strings.Contains(out, "Stored preference; not yet applied") {
		t.Fatalf("help must qualify unapplied preferences: %d %q %q", code, out, errOut)
	}
	for _, claim := range []string{"strict syncs", "Send each scan result", "Days the local event log is kept"} {
		if strings.Contains(out, claim) {
			t.Errorf("help promises runtime behavior: %s", claim)
		}
	}
	// scan reads control.scan_upload; only the log keys are stored without an effect yet.
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "control.") && strings.Contains(l, "not yet applied") {
			t.Errorf("help calls an applied setting unapplied: %s", l)
		}
	}
}

func TestConfigLockedCommands(t *testing.T) {
	for _, source := range []config.Source{config.SourceManaged, config.SourceOrganisation} {
		for _, verb := range []string{"set", "unset"} {
			t.Run(string(source)+"/"+verb, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "config.yaml")
				before := []byte("control:\n  scan_upload: on\n")
				if err := os.WriteFile(path, before, 0o600); err != nil {
					t.Fatal(err)
				}
				var out, errOut bytes.Buffer
				code := ExitOK
				c := newConfigWithStore(context.Background(), &out, &errOut, &code, func() (config.Store, error) {
					return config.Store{Path: path, Locks: []config.Value{{Key: "control.scan_upload", Value: "on", Source: source}}}, nil
				})
				args := []string{verb, "control.scan_upload"}
				if verb == "set" {
					args = append(args, "off")
				}
				c.SetArgs(args)
				if err := c.Execute(); err != nil {
					t.Fatal(err)
				}
				if code != ExitUsage || out.Len() != 0 || !strings.Contains(errOut.String(), string(source)+" configuration") {
					t.Errorf("locked command: %d %q %q", code, out.String(), errOut.String())
				}
				after, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(before, after) {
					t.Fatalf("locked file changed: %q %v", after, err)
				}
			})
		}
	}
}
