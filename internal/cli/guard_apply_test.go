// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/pkg/policy"
)

// guardApplySystem runs guard apply with an injected identity of effective user euid (Linux, no sudo; HOME and
// SECRUNA_HOME are the test home of dir) and every system path below sysroot. Root runs unattended (--yes, standard
// input not a terminal); anyone else is a person at a terminal.
func guardApplySystem(t *testing.T, dir, sysroot string, euid int, args ...string) (int, string, string) {
	t.Helper()
	env := map[string]string{"HOME": filepath.Join(dir, "home"), "USER": "alice", "SECRUNA_HOME": filepath.Join(dir, "home", ".secruna")}
	id := apply.Identity{GOOS: "linux", Euid: euid, Getenv: func(k string) string { return env[k] }}
	in := typist(&codeTerm{})
	if euid == 0 {
		in = notTerminal()
	}
	var stdout, stderr bytes.Buffer
	ctx := cli.WithSystem(cli.WithCaller(t.Context(), in, euid == 0), id, sysroot)
	code := cli.Run(ctx, append([]string{"guard", "apply"}, args...), &stdout, &stderr, cli.Build{Version: "0.1.0"})
	return code, stdout.String(), stderr.String()
}

// TestGuardApplySystemScopeNeedsAdmin: --scope system as a non-root user exits 2 with exactly the message of
// guard-runtime §11.1 step 1, before any other check, and writes nothing, with or without --emit-fragment.
func TestGuardApplySystemScopeNeedsAdmin(t *testing.T) {
	dir, _ := guardHome(t, "observe", "2.1.327")
	sysroot := t.TempDir()
	before := tree(t, dir)
	const want = "secruna guard apply: system scope needs administrator rights; re-run with sudo, or use --scope user\n"
	for _, extra := range [][]string{{"--yes"}, {"--emit-fragment"}, {"--dry-run"}, {"--emit-fragment", "--dry-run"}} {
		code, out, errs := guardApplySystem(t, dir, sysroot, 1000, append([]string{"--scope", "system"}, extra...)...)
		if code != cli.ExitUsage || out != "" || errs != want {
			t.Errorf("%v: exit %d, stdout %q, stderr %q; want exit 2 and %q", extra, code, out, errs, want)
		}
	}
	if diff := cmp.Diff(before, tree(t, dir)); diff != "" {
		t.Errorf("a refused system apply wrote (-before +after):\n%s", diff)
	}
	if got := tree(t, sysroot); len(got) != 0 {
		t.Errorf("a refused system apply wrote system files: %v", got)
	}
}

// TestGuardApplySystemScopeInstall exercises the command through the system
// transaction, including managed precedence (B.10) and the system manifest (B.11).
func TestGuardApplySystemScopeInstall(t *testing.T) {
	t.Logf("real effective uid=%d; real chown=%t", os.Geteuid(), os.Geteuid() == 0)
	for _, discarded := range []bool{false, true} {
		t.Run(fmt.Sprintf("discarded=%t", discarded), func(t *testing.T) {
			dir, _ := guardHome(t, "enforce", "2.1.327")
			sysroot := t.TempDir()
			managed := filepath.Join(sysroot, "etc", "claude-code")
			if discarded {
				remote := filepath.Join(sysroot, dir, "home", ".claude", "remote-settings.json")
				if err := os.MkdirAll(filepath.Dir(remote), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(remote, []byte(`{"permissions":{"deny":["Bash(*)"]}}`), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			before, systemBefore := tree(t, dir), tree(t, sysroot)
			code, out, errs := guardApplySystem(t, dir, sysroot, 0, "--scope", "system", "--client", "claude-code", "--yes")
			if diff := cmp.Diff(before, tree(t, dir)); diff != "" {
				t.Errorf("system apply changed user configuration or state (-before +after):\n%s", diff)
			}
			if discarded {
				if code != cli.ExitUsage || out != "" || !strings.Contains(errs, apply.GapDiscarded) {
					t.Fatalf("exit %d, stdout %q, stderr %q; want managed precedence refusal", code, out, errs)
				}
				if diff := cmp.Diff(systemBefore, tree(t, sysroot)); diff != "" {
					t.Errorf("refused install wrote system files (-before +after):\n%s", diff)
				}
				code, out, errs = guardApplySystem(t, dir, sysroot, 0, "--scope", "system", "--client", "claude-code", "--emit-fragment", "--yes")
				if code != cli.ExitOK || errs != "" || !strings.Contains(out, apply.GapDiscarded) {
					t.Fatalf("fragment: exit %d, stdout %q, stderr %q", code, out, errs)
				}
				fragment := filepath.Join(dir, "home", ".secruna", "state", "managed-fragment", "claude-code.json")
				data, err := os.ReadFile(fragment)
				if err != nil || !json.Valid(data) || !bytes.Contains(data, []byte(`"hooks"`)) || !strings.Contains(out, string(data)) {
					t.Fatalf("fragment not written and printed: %s, %v", data, err)
				}
				if diff := cmp.Diff(systemBefore, tree(t, sysroot)); diff != "" {
					t.Errorf("fragment wrote system files (-before +after):\n%s", diff)
				}
				return
			}
			if code != cli.ExitOK || errs != "" {
				t.Fatalf("exit %d; stderr:\n%s", code, errs)
			}
			drop := filepath.Join(managed, "managed-settings.d", "50-secruna.json")
			data, err := os.ReadFile(drop)
			if err != nil || !json.Valid(data) || !bytes.Contains(data, []byte(`"/var/lib/secruna"`)) {
				t.Fatalf("managed drop-in missing or invalid: %s, %v", data, err)
			}
			manifest := filepath.Join(sysroot, "etc", "secruna", "applied.json")
			data, err = os.ReadFile(manifest)
			if err != nil {
				t.Fatal(err)
			}
			var m apply.Manifest
			if err := json.Unmarshal(data, &m); err != nil {
				t.Fatal(err)
			}
			if m.Schema != apply.ManifestSchema || m.StateHome != "/var/lib/secruna" || len(m.Installs) != 1 {
				t.Fatalf("unexpected system manifest: %+v", m)
			}
			i := m.Installs[0]
			if i.Scope != "system" || len(i.Files) != 1 || i.Files[0].Path != drop {
				t.Errorf("unexpected system install: %+v", i)
			}
			if m.UpdatedAt != "2026-11-22T14:30:58.000Z" || i.InstallID != "ins_01m81tnknme00r000000000001" {
				t.Error("system install did not use the injected clock and identifier")
			}
			for _, p := range []string{drop, manifest} {
				info, err := os.Stat(p)
				if err != nil || info.Mode().Perm() != 0o644 {
					t.Errorf("system file mode: %v, %v; want 0644", info, err)
				}
			}
			users, err := os.Stat(filepath.Join(sysroot, "var", "lib", "secruna", "users"))
			if err != nil || !users.IsDir() || users.Mode().Perm() != 0o733 || users.Mode()&os.ModeSticky == 0 {
				t.Errorf("users directory: %v, %v; want mode 1733", users, err)
			}
			if !strings.Contains(out, "System manifest: /etc/secruna/applied.json") {
				t.Errorf("system apply output lacks the manifest: %s", out)
			}
		})
	}
}

// TestGuardApplyEmitFragment: as root, --scope system --emit-fragment prints the drop-in content and writes no
// managed file, no manifest and no system state. With --dry-run it writes nothing at all; without, the only file is
// the copy for the administrator in the invoking user's $SECRUNA_HOME/state/managed-fragment (policy-language B.10 V2).
func TestGuardApplyEmitFragment(t *testing.T) {
	dir, _ := guardHome(t, "enforce", "2.1.327")
	sysroot := t.TempDir()
	before := tree(t, dir)
	code, out, errs := guardApplySystem(t, dir, sysroot, 0, "--scope", "system", "--emit-fragment", "--dry-run")
	if code != cli.ExitOK {
		t.Fatalf("dry run: exit %d; stderr:\n%s", code, errs)
	}
	for _, want := range []string{`"hooks"`, `/var/lib/secruna`, "managed-fragment/claude-code.json"} {
		if !strings.Contains(out, want) {
			t.Errorf("dry-run output lacks %q:\n%s", want, out)
		}
	}
	if diff := cmp.Diff(before, tree(t, dir)); diff != "" {
		t.Errorf("--emit-fragment --dry-run wrote (-before +after):\n%s", diff)
	}

	code, out, errs = guardApplySystem(t, dir, sysroot, 0, "--scope", "system", "--emit-fragment", "--yes")
	if code != cli.ExitOK {
		t.Fatalf("exit %d; stderr:\n%s", code, errs)
	}
	if got := tree(t, sysroot); len(got) != 0 {
		t.Errorf("--emit-fragment wrote system files: %v", got)
	}
	frag := filepath.Join(dir, "home", ".secruna", "state", "managed-fragment", "claude-code.json")
	after := tree(t, dir)
	for p, v := range after {
		if p != frag && before[p] != v {
			t.Errorf("--emit-fragment wrote %s", p)
		}
	}
	data, err := os.ReadFile(frag)
	if err != nil {
		t.Fatalf("no fragment copy in the invoking user's home: %v", err)
	}
	if !strings.Contains(out, string(data)) || !strings.Contains(string(data), `"hooks"`) {
		t.Errorf("output does not print the fragment %s:\n%s", data, out)
	}
}

// TestGuardApplyFragmentTypedCode exercises the terminal code through the command,
// including a mismatch that must leave the invoking user's home unchanged (§10.2).
func TestGuardApplyFragmentTypedCode(t *testing.T) {
	for _, typo := range []bool{false, true} {
		t.Run(fmt.Sprintf("typo=%t", typo), func(t *testing.T) {
			dir, _ := guardHome(t, "enforce", "2.1.327")
			sysroot := t.TempDir()
			env := map[string]string{"HOME": filepath.Join(dir, "home"), "USER": "alice"}
			id := apply.Identity{GOOS: "linux", Euid: 0, Getenv: func(k string) string { return env[k] }}
			term := &codeTerm{typo: typo}
			ctx := cli.WithSystem(cli.WithCaller(t.Context(), typist(term), true), id, sysroot)
			before := tree(t, dir)
			var out, errs bytes.Buffer
			code := cli.Run(ctx, []string{"guard", "apply", "--scope", "system", "--emit-fragment"}, &out, &errs, cli.Build{Version: "0.1.0"})
			if term.in == nil || !strings.Contains(term.out.String(), "managed-fragment") {
				t.Error("fragment path and typed code were not confirmed on the terminal")
			}
			if typo {
				if code != cli.ExitUsage || !strings.Contains(errs.String(), apply.ErrNotConfirmed.Error()) || out.Len() != 0 {
					t.Errorf("mismatch: exit %d, out %q, err %q", code, out.String(), errs.String())
				}
				if diff := cmp.Diff(before, tree(t, dir)); diff != "" {
					t.Errorf("mismatch wrote files (-before +after):\n%s", diff)
				}
			} else if code != cli.ExitOK || !strings.Contains(out.String(), `"hooks"`) {
				t.Errorf("confirmed fragment: exit %d, err %q", code, errs.String())
			}
			if got := tree(t, sysroot); len(got) != 0 {
				t.Errorf("fragment wrote system files: %v", got)
			}
		})
	}
}

// TestGuardApplyClientFloors: Claude Code 2.1.270 is below the minimum to install of policy-language B.9, so apply
// refuses it with the upgrade instruction in observe and enforce, with and without --allow-fail-open, at user scope
// and at system scope, and writes nothing.
func TestGuardApplyClientFloors(t *testing.T) {
	const want = "Claude Code 2.1.270 is below the minimum supported version 2.1.274; upgrade Claude Code to 2.1.274 or later"
	for _, mode := range []string{"observe", "enforce"} {
		for _, failOpen := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s fail-open %t", mode, failOpen), func(t *testing.T) {
				dir, _ := guardHome(t, mode, "2.1.270")
				sysroot := t.TempDir()
				before := tree(t, dir)
				var extra []string
				if failOpen {
					extra = []string{"--allow-fail-open"}
				}
				for _, flag := range []string{"--yes", "--dry-run"} {
					code, out, errs := guardApply(t, append([]string{"--client", "claude-code", flag}, extra...)...)
					if code != cli.ExitUsage || out != "" || !strings.Contains(errs, want) {
						t.Errorf("user scope %s: exit %d, stdout %q, stderr %q; want exit 2 and %q", flag, code, out, errs, want)
					}
				}
				for _, flags := range [][]string{{"--yes"}, {"--dry-run"}, {"--emit-fragment", "--yes"}, {"--emit-fragment", "--dry-run"}} {
					args := append([]string{"--scope", "system"}, flags...)
					code, out, errs := guardApplySystem(t, dir, sysroot, 0, append(args, extra...)...)
					if code != cli.ExitUsage || out != "" || !strings.Contains(errs, want) {
						t.Errorf("system scope %v: exit %d, stdout %q, stderr %q; want exit 2 and %q", flags, code, out, errs, want)
					}
				}
				if diff := cmp.Diff(before, tree(t, dir)); diff != "" {
					t.Errorf("a refused apply wrote (-before +after):\n%s", diff)
				}
				if got := tree(t, sysroot); len(got) != 0 {
					t.Errorf("a refused apply wrote system files: %v", got)
				}
			})
		}
	}
}

// TestGuardApplyCursorSurfaces follows the Cursor rows of policy-language B.9: the IDE, when it is installed, is held
// to its own version, never to the CLI's date-stamped one, which is above every IDE floor; a machine with only the CLI
// has no fixed minimum and is recorded as such. An IDE or a CLI whose version cannot be read refuses. The Cursor hook must name a binary called
// secruna, so the test runs in a copy of this test binary under that name.
func TestGuardApplyCursorSurfaces(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(self) != "secruna" {
		data, err := os.ReadFile(self)
		if err != nil {
			t.Fatal(err)
		}
		bin := filepath.Join(t.TempDir(), "secruna")
		if err := os.WriteFile(bin, data, 0o700); err != nil { //nolint:gosec // G306: an executable under t.TempDir
			t.Fatal(err)
		}
		out, err := exec.CommandContext(t.Context(), bin, "-test.v", "-test.run=^TestGuardApplyCursorSurfaces$").CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte("--- PASS: TestGuardApplyCursorSurfaces/none_enforce")) {
			t.Fatalf("as secruna: %v\n%s", err, out)
		}
		return
	}
	const (
		cliBuild = "echo 2026.01.28-fd13201\n"
		unknown  = "Cursor IDE (version unknown) is below the minimum supported version 3.0.0"
		cliOnly  = "note: only the Cursor CLI was found in PATH"
	)
	for _, tc := range []struct {
		name, ide, cli   string // the body of the fake cursor and cursor-agent; "" is not installed
		writable         bool   // anyone may write the fake cursor, so it is not run
		surface, version string // the recorded install
		refusal          string
	}{
		{name: "ide", ide: "echo 3.21.18\n", surface: "any", version: "3.21.18"},
		{name: "cli", cli: cliBuild, surface: "cli", version: "2026.01.28-fd13201"},
		{name: "both", ide: "echo 3.21.18\n", cli: cliBuild, surface: "any", version: "3.21.18"},
		{name: "old ide", ide: "echo 2.9.0\n", refusal: "Cursor IDE 2.9.0 is below the minimum supported version 3.0.0"},
		{name: "old ide beside the cli", ide: "echo 2.9.0\n", cli: cliBuild, refusal: "Cursor IDE 2.9.0 is below the minimum supported version 3.0.0"},
		{name: "unreadable ide beside the cli", ide: "exit 1\n", cli: cliBuild, refusal: unknown},
		{name: "untrusted ide beside the cli", ide: "echo 3.21.18\n", writable: true, cli: cliBuild, refusal: unknown},
		{name: "unreadable cli", cli: "exit 1\n", refusal: unknown},
		{name: "none", refusal: unknown},
	} {
		for _, mode := range []string{"observe", "enforce"} {
			t.Run(tc.name+" "+mode, func(t *testing.T) {
				dir, _ := guardHome(t, mode, "2.1.327")
				t.Setenv("CURSOR_CONFIG_DIR", "")
				t.Setenv("XDG_CONFIG_HOME", "")
				bin := t.TempDir()
				t.Setenv("PATH", bin)
				if tc.ide != "" {
					script(t, filepath.Join(bin, "cursor"), tc.ide)
				}
				if tc.writable {
					if err := os.Chmod(filepath.Join(bin, "cursor"), 0o777); err != nil {
						t.Fatal(err)
					}
				}
				if tc.cli != "" {
					script(t, filepath.Join(bin, "cursor-agent"), tc.cli)
				}
				before := tree(t, dir)
				if tc.refusal == "" {
					code, out, errs := guardApply(t, "--client", "cursor", "--dry-run")
					if code != cli.ExitOK || strings.Contains(out, cliOnly) != (tc.surface == "cli") {
						t.Errorf("dry run: exit %d, stderr %q; want exit 0 and the CLI note only for the CLI alone:\n%s", code, errs, out)
					}
				}
				code, out, errs := guardApply(t, "--client", "cursor", "--yes")
				if tc.refusal != "" {
					if code != cli.ExitUsage || out != "" || !strings.Contains(errs, tc.refusal) {
						t.Errorf("exit %d, stdout %q, stderr %q; want exit 2 and %q", code, out, errs, tc.refusal)
					}
					if diff := cmp.Diff(before, tree(t, dir)); diff != "" {
						t.Errorf("a refused apply wrote (-before +after):\n%s", diff)
					}
					return
				}
				if code != cli.ExitOK {
					t.Fatalf("exit %d; stderr:\n%s", code, errs)
				}
				data, err := os.ReadFile(filepath.Join(dir, "home", ".secruna", "state", "applied.json"))
				if err != nil {
					t.Fatal(err)
				}
				var m apply.Manifest
				if err := json.Unmarshal(data, &m); err != nil || len(m.Installs) != 1 {
					t.Fatalf("manifest: %v\n%s", err, data)
				}
				if in := m.Installs[0]; in.Surface != tc.surface || in.ClientVersion != tc.version {
					t.Errorf("recorded surface %q version %q, want %q %q", in.Surface, in.ClientVersion, tc.surface, tc.version)
				}
			})
		}
	}
}

// TestGuardApplyCodexEnforceB9 follows the Codex row of policy-language B.9, line 3999 (minimum to install 0.166.0; minimum
// for enforce without --allow-fail-open: "not applicable (no fail-closed switch); enforce is allowed with the gap
// reported"): apply's check lets enforce through without --allow-fail-open, the capability column reports the gap,
// and below 0.166.0 it refuses in every mode with the upgrade instruction.
func TestGuardApplyCodexEnforceB9(t *testing.T) {
	plan := apply.InstallPlan{Client: "codex", ClientVersion: "0.171.0", Mode: "enforce"}
	if err := apply.CheckFloor(plan, false, false); err != nil {
		t.Errorf("Codex 0.171.0 enforce without --allow-fail-open refused: %v", err)
	}
	c, err := compile.Capabilities(compile.TargetCodex, "0.171.0")
	if err != nil || c.FailClosed != "no" || !slices.Contains(c.Gaps, "hook_failure_does_not_block") {
		t.Errorf("Codex column = %+v, %v; want fail closed \"no\" with the gap hook_failure_does_not_block", c, err)
	}
	for _, mode := range []policy.Mode{policy.ModeObserve, policy.ModeEnforce} {
		for _, failOpen := range []bool{false, true} {
			plan.ClientVersion, plan.Mode = "0.160.0", string(mode)
			err := apply.CheckFloor(plan, failOpen, false)
			if !errors.Is(err, apply.ErrRefused) || !errors.Is(err, compile.ErrClientRefused) || !strings.Contains(err.Error(), "upgrade Codex to 0.166.0 or later") {
				t.Errorf("Codex 0.160.0 %s fail-open %t: err = %v, want the upgrade instruction", mode, failOpen, err)
			}
		}
	}
}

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
