// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/platform/tty"
)

// guardHome sets up a test home with a user policy, ~/.claude/settings.json
// and a fake claude that prints version, and points HOME, SECRUNA_HOME,
// CLAUDE_CONFIG_DIR and PATH at it. It returns the test directory and the
// settings path.
func guardHome(t *testing.T, mode, version string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	state := filepath.Join(home, ".secruna")
	cfg := filepath.Join(dir, "claude-config")
	bin := t.TempDir()
	for _, d := range []string{state, cfg} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	policy := "version: 1\nname: acme-test\nmode: " + mode + "\n"
	if err := os.WriteFile(filepath.Join(state, "policy.yaml"), []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(cfg, "settings.json")
	if err := os.WriteFile(settings, []byte("{\n  \"model\": \"opus\",\n  \"env\": {\"API_TOKEN\": \"{{secret:generic:1}}\"}\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	script(t, filepath.Join(bin, "claude"), "echo '"+version+" (Claude Code)'\n")
	t.Setenv("HOME", home)
	t.Setenv("SECRUNA_HOME", state)
	t.Setenv("CLAUDE_CONFIG_DIR", cfg)
	t.Setenv("PATH", bin)
	return dir, settings
}

func tree(t *testing.T, root string) map[string]string {
	t.Helper()
	m := map[string]string{}
	r, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		b, err := r.ReadFile(rel)
		if err != nil {
			return err
		}
		m[p] = fmt.Sprintf("%x %d", sha256.Sum256(b), info.ModTime().UnixNano())
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return m
}

// guardApply runs guard apply as a person at a terminal who types back the code (§10.2).
func guardApply(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return guardApplyAs(t, typist(&codeTerm{}), false, args...)
}

// guardApplyAs runs guard apply with the given caller inputs and effective user.
func guardApplyAs(t *testing.T, caller tty.Inputs, root bool, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := cli.Run(cli.WithCaller(t.Context(), caller, root), append([]string{"guard", "apply"}, args...), &stdout, &stderr, cli.Build{Version: "0.1.0"})
	return code, stdout.String(), stderr.String()
}

// TestGuardApplyDryRunWritesNothing: acceptance 1 through the command.
func TestGuardApplyDryRunWritesNothing(t *testing.T) {
	dir, settings := guardHome(t, "observe", "2.1.327")
	before := tree(t, dir)
	code, out, errs := guardApply(t, "--client", "claude-code", "--dry-run")
	if code != cli.ExitOK {
		t.Fatalf("exit %d; stderr:\n%s", code, errs)
	}
	if diff := cmp.Diff(before, tree(t, dir)); diff != "" {
		t.Fatalf("dry run changed files (-before +after):\n%s", diff)
	}
	for _, want := range []string{"--- " + settings, "+++ " + settings, "+  \"hooks\": {", "compilation", "Nothing written (dry run)"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

// TestGuardApplyFailOpenFloor: acceptance 5 through the command. Enforce on
// Claude Code 2.1.290 exits 2 and writes nothing unless --allow-fail-open.
func TestGuardApplyFailOpenFloor(t *testing.T) {
	dir, settings := guardHome(t, "enforce", "2.1.290")
	original, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	code, out, errs := guardApply(t, "--client", "claude-code", "--yes")
	if code != cli.ExitUsage || !strings.Contains(errs, "2.1.295") || out != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q; want exit 2 naming the floor", code, out, errs)
	}
	if got, _ := os.ReadFile(settings); !bytes.Equal(got, original) {
		t.Fatal("refused apply wrote the settings")
	}
	code, out, errs = guardApply(t, "--client", "claude-code", "--yes", "--allow-fail-open")
	if code != cli.ExitOK {
		t.Fatalf("with --allow-fail-open: exit %d; stderr:\n%s", code, errs)
	}
	if got, _ := os.ReadFile(settings); bytes.Equal(got, original) || !strings.Contains(out, settings) {
		t.Fatalf("with --allow-fail-open nothing was applied; stdout:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "home", ".secruna", "state", "applied.json")); err != nil {
		t.Fatalf("no manifest: %v", err)
	}
}

// TestGuardApplyNeedsYesWithoutTTY: §11.1 step 6.
func TestGuardApplyNeedsYesWithoutTTY(t *testing.T) {
	_, settings := guardHome(t, "observe", "2.1.327")
	original, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, _ := guardApplyAs(t, notTerminal(), false, "--client", "claude-code"); code != cli.ExitUsage {
		t.Fatalf("exit %d, want 2", code)
	}
	if got, _ := os.ReadFile(settings); !bytes.Equal(got, original) {
		t.Fatal("unconfirmed apply wrote the settings")
	}
}

// TestGuardApplyLogsAndProtectsConfigDir: §11.1 step 11. The command logs guard.applied once, and the native deny
// list protects the settings file of a CLAUDE_CONFIG_DIR not named .claude and, on macOS, the keychains.
func TestGuardApplyLogsAndProtectsConfigDir(t *testing.T) {
	dir, settings := guardHome(t, "enforce", "2.1.327")
	code, out, errs := guardApply(t, "--client", "claude-code", "--yes")
	if code != cli.ExitOK {
		t.Fatalf("exit %d; stderr:\n%s", code, errs)
	}
	if log := events(t, filepath.Join(dir, "home", ".secruna")); strings.Count(log, `"type":"guard.applied"`) != 1 {
		t.Fatalf("guard.applied not logged once:\n%s\noutput:\n%s", log, out)
	}
	written, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	wants := []string{"claude-config/settings.json)", "claude-config/settings.local.json)"}
	if runtime.GOOS == "darwin" {
		wants = append(wants, "Library/Keychains/**)")
	}
	for _, want := range wants {
		if !strings.Contains(string(written), want) {
			t.Errorf("native deny list lacks %q", want)
		}
	}
}

// TestGuardApplyRefusesInvalidPolicy: an absent or invalid policy refuses.
func TestGuardApplyRefusesInvalidPolicy(t *testing.T) {
	dir, _ := guardHome(t, "observe", "2.1.327")
	policyPath := filepath.Join(dir, "home", ".secruna", "policy.yaml")
	for name, content := range map[string]string{"absent": "", "invalid": "version: 1\nname: x\nmode: sometimes\n"} {
		t.Run(name, func(t *testing.T) {
			if content == "" {
				_ = os.Remove(policyPath)
			} else if err := os.WriteFile(policyPath, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if code, _, _ := guardApply(t, "--client", "claude-code", "--yes"); code != cli.ExitUsage {
				t.Fatalf("exit %d, want 2", code)
			}
		})
	}
}
