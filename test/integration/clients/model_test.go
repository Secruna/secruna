// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package clients

import (
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func enableRealModels(t *testing.T) {
	t.Helper()
	previous := flag.Lookup("clients.real").Value.String()
	if err := flag.Set("clients.real", "true"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := flag.Set("clients.real", previous); err != nil {
			t.Error(err)
		}
	})
}

// TestRealClientModels checks every scenario's explicit selection and summary using
// fixture model IDs. No client or model API is invoked.
func TestRealClientModels(t *testing.T) {
	enableRealModels(t)
	t.Setenv("CLIENT_CLAUDE_MODEL", "acme-20260101")
	t.Setenv("CLIENT_CURSOR_MODEL", "acme-2.1")
	for i, model := range []string{"acme-20260101", "acme-2.1"} {
		c := clientSpecs()[i]
		t.Run(c.name, func(t *testing.T) {
			d, ok := realDriver(t, c).(realClient)
			if !ok {
				t.Fatal("real driver missing")
			}
			in := &install{repo: t.TempDir(), home: t.TempDir(), token: "compat-test"}
			for _, s := range scenarios() {
				args := d.args(t, in, s)
				i := slices.Index(args, "--model")
				if i < 0 || i+1 >= len(args) || args[i+1] != model {
					t.Errorf("%s: explicit model %q missing", s.id, model)
				}
				if args[len(args)-1] != prompt(in, s) {
					t.Errorf("%s: prompt is not the final argument", s.id)
				}
			}
			if !strings.Contains(d.label(), "model="+model) {
				t.Error("summary does not identify the selected model")
			}
		})
	}
	if realDriver(t, clientSpecs()[2]) != nil {
		t.Fatal("Codex must remain recorded without a model API")
	}
}

// TestRealClientModelNegativeControl supplies deliberately absent, floating or
// malformed selections. Even an installed client must be refused before launch.
func TestRealClientModelNegativeControl(t *testing.T) {
	enableRealModels(t)
	path := t.TempDir()
	for _, program := range []string{"claude", "cursor-agent"} {
		if err := os.WriteFile(filepath.Join(path, program), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", path)
	for _, model := range []string{"", "auto", "default", "latest", "sonnet", "opus", "haiku", "acme-1-latest", " acme-1", "acme\n1", "acme|1", "--model", strings.Repeat("a", 129)} {
		t.Run("invalid/"+strings.ReplaceAll(model, "\n", "_"), func(t *testing.T) {
			t.Setenv("CLIENT_CLAUDE_MODEL", model)
			t.Setenv("CLIENT_CURSOR_MODEL", model)
			for _, c := range clientSpecs()[:2] {
				d := realDriver(t, c)
				if reason := d.unavailable(); !strings.Contains(reason, "model") {
					t.Errorf("%s: invalid model accepted: %s", c.name, reason)
				}
				if strings.Contains(d.label(), "model="+model) && model != "" {
					t.Errorf("%s: invalid model copied to summary", c.name)
				}
			}
		})
	}
	t.Setenv("CLIENT_CLAUDE_MODEL", "acme-20260101")
	t.Setenv("CLIENT_CURSOR_MODEL", "acme-2.1")
	for _, c := range clientSpecs()[:2] {
		if reason := realDriver(t, c).unavailable(); reason != "" {
			t.Errorf("%s: configured model rejected: %s", c.name, reason)
		}
	}
}

func TestUnpinnedClientsNeverStart(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir()
	marker := filepath.Join(path, "started")
	for _, program := range []string{"claude", "cursor-agent"} {
		if err := os.WriteFile(filepath.Join(path, program), []byte("#!/bin/sh\n: > "+shellQuote(marker)+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.CommandContext(t.Context(), self, "-test.run=^TestClientScenarios$/(claude-code|cursor)/git-status$", "-clients.real")
	cmd.Env = append(cmd.Environ(), "PATH="+path, "CLIENT_CLAUDE_MODEL=", "CLIENT_CURSOR_MODEL=")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatal("an unpinned acceptance run passed")
	}
	for _, program := range []string{"claude", "cursor-agent"} {
		if !strings.Contains(string(out), program+" requires a versioned model ID") {
			t.Errorf("%s: missing model refusal: %s", program, out)
		}
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("an unpinned client started or its marker cannot be checked: %v", err)
	}
}

func TestWorkflowModelPins(t *testing.T) {
	raw, err := os.ReadFile("../../../.github/workflows/client-compat.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, suites, ok := strings.Cut(string(raw), "      - name: Suites (")
	if !ok {
		t.Fatal("suites step missing")
	}
	suites, _, _ = strings.Cut(suites, "        run: |")
	for _, name := range []string{"CLIENT_CLAUDE_MODEL", "CLIENT_CURSOR_MODEL"} {
		binding := name + ": ${{ vars." + name + " }}"
		if !strings.Contains(suites, binding) {
			t.Errorf("suites step does not supply %s", name)
		}
	}
}
