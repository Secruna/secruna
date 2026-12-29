// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/platform/tty"
)

// guardRemove runs guard remove as a person at a terminal who types back the code (§10.2).
func guardRemove(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return guardRemoveAs(t, typist(&codeTerm{}), false, args...)
}

// guardRemoveAs runs guard remove with the given caller inputs and effective user.
func guardRemoveAs(t *testing.T, caller tty.Inputs, root bool, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := cli.RunGuardRemove(cli.WithCaller(t.Context(), caller, root), args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// TestGuardRemoveRestoresOriginal: apply then remove through the commands leaves the settings byte-identical and
// logs guard.removed with byte_identical true in the local event log (guard-runtime §11.3 step 5).
func TestGuardRemoveRestoresOriginal(t *testing.T) {
	dir, settings := guardHome(t, "observe", "2.1.327")
	original, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, errs := guardApply(t, "--client", "claude-code", "--yes"); code != cli.ExitOK {
		t.Fatalf("apply: exit %d; stderr:\n%s", code, errs)
	}
	code, out, errs := guardRemove(t, "--client", "claude-code", "--scope", "user")
	if code != cli.ExitOK || !strings.Contains(out, "byte-identical") {
		t.Fatalf("remove: exit %d; stdout:\n%s\nstderr:\n%s", code, out, errs)
	}
	if got, _ := os.ReadFile(settings); !bytes.Equal(got, original) {
		t.Fatalf("settings not restored:\n%s", got)
	}
	logs, err := filepath.Glob(filepath.Join(dir, "home", ".secruna", "events", "*.jsonl"))
	var events []byte
	for _, p := range logs {
		b, rerr := os.ReadFile(p)
		events, err = append(events, b...), errors.Join(err, rerr)
	}
	if err != nil || !bytes.Contains(events, []byte(`"guard.removed"`)) || !bytes.Contains(events, []byte(`"byte_identical":true`)) {
		t.Fatalf("guard.removed not logged (%v):\n%s", err, events)
	}
}

// TestGuardRemoveExitsTwo: acceptance 3 at the command. A refused remove (here an unparsable manifest) exits 2 and
// writes nothing; so does an unknown scope.
func TestGuardRemoveExitsTwo(t *testing.T) {
	dir, settings := guardHome(t, "observe", "2.1.327")
	if code, _, errs := guardApply(t, "--client", "claude-code", "--yes"); code != cli.ExitOK {
		t.Fatalf("apply: exit %d; stderr:\n%s", code, errs)
	}
	applied, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, _ := guardRemove(t, "--scope", "galaxy"); code != cli.ExitUsage {
		t.Fatalf("unknown scope: exit %d, want 2", code)
	}
	if err := os.WriteFile(filepath.Join(dir, "home", ".secruna", "state", "applied.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errs := guardRemove(t)
	if code != cli.ExitUsage || !strings.Contains(errs, "secruna guard remove:") {
		t.Fatalf("exit %d, stderr %q; want 2", code, errs)
	}
	if got, _ := os.ReadFile(settings); !bytes.Equal(got, applied) {
		t.Fatal("a refused remove wrote the settings")
	}
}

func TestGuardRemoveRefusesSymlinkConfigRoot(t *testing.T) {
	for _, rootName := range []string{"default", "relocated", "relocated-trailing-separator"} {
		for _, state := range []string{"existing", "created", "edited"} {
			t.Run(rootName+"/"+state, func(t *testing.T) {
				dir, settings := guardHome(t, "observe", "2.1.327")
				cfg := filepath.Dir(settings)
				if rootName == "default" {
					cfg = filepath.Join(dir, "home", ".claude")
					if err := os.Rename(filepath.Dir(settings), cfg); err != nil {
						t.Fatal(err)
					}
					t.Setenv("CLAUDE_CONFIG_DIR", "")
					settings = filepath.Join(cfg, "settings.json")
				}
				if rootName == "relocated-trailing-separator" {
					t.Setenv("CLAUDE_CONFIG_DIR", cfg+string(filepath.Separator))
				}
				if state == "created" {
					if err := os.Remove(settings); err != nil {
						t.Fatal(err)
					}
				}
				if code, _, errs := guardApply(t, "--client", "claude-code", "--yes"); code != cli.ExitOK {
					t.Fatalf("apply: exit %d; stderr: %s", code, errs)
				}
				if state == "edited" {
					r, err := os.OpenRoot(cfg)
					if err != nil {
						t.Fatal(err)
					}
					data, err := r.ReadFile("settings.json")
					if err != nil {
						t.Fatal(err)
					}
					data = bytes.Replace(data, []byte(`"model": "opus"`), []byte(`"model": "sonnet"`), 1)
					if err := r.WriteFile("settings.json", data, 0o600); err != nil {
						t.Fatal(err)
					}
					if err := r.Close(); err != nil {
						t.Fatal(err)
					}
				}
				outside := filepath.Join(dir, "outside")
				if err := os.Rename(cfg, outside); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, cfg); err != nil {
					t.Fatal(err)
				}
				before := tree(t, outside)
				stateDir := filepath.Join(dir, "home", ".secruna")
				beforeState := tree(t, stateDir)
				code, _, errs := guardRemove(t, "--client", "claude-code", "--scope", "user")
				if code != cli.ExitUsage || !strings.Contains(errs, "outside the configuration root") {
					t.Errorf("remove: exit %d; stderr: %s; want refusal with exit 2", code, errs)
				}
				if diff := cmp.Diff(before, tree(t, outside)); diff != "" {
					t.Errorf("remove changed external files (-before +after):\n%s", diff)
				}
				if diff := cmp.Diff(beforeState, tree(t, stateDir)); diff != "" {
					t.Errorf("remove changed state or logs (-before +after):\n%s", diff)
				}
				if got, err := os.Readlink(cfg); err != nil || got != outside {
					t.Errorf("configuration link changed: %q, %v", got, err)
				}
			})
		}
	}
}

// guardRemoveSystem runs guard remove --scope system on the machine below sysroot as root without a terminal
// (euid 0) or as a person (any other euid). With sudo, dev ran it through sudo: HOME is still dev's, as macOS keeps
// it, and the account records of dev and root are below dir.
func guardRemoveSystem(t *testing.T, dir, sysroot string, euid int, sudo bool) (int, string, string) {
	t.Helper()
	env := map[string]string{"HOME": filepath.Join(dir, "home")}
	if sudo {
		env["SUDO_USER"] = "dev"
	}
	homes := map[string]string{"dev": filepath.Join(dir, "home"), "root": filepath.Join(dir, "root")}
	id := apply.Identity{GOOS: "linux", Euid: euid, Getenv: func(k string) string { return env[k] }, LookupUser: func(name string) (*user.User, error) {
		if homes[name] == "" {
			return nil, user.UnknownUserError(name)
		}
		return &user.User{Username: name, Uid: "501", Gid: "20", HomeDir: homes[name]}, nil
	}}
	in := typist(&codeTerm{})
	if euid == 0 {
		in = notTerminal()
	}
	var stdout, stderr bytes.Buffer
	ctx := cli.WithSystem(cli.WithCaller(t.Context(), in, euid == 0), id, sysroot)
	code := cli.RunGuardRemove(ctx, []string{"--scope", "system", "--client", "claude-code", "--yes"}, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// TestGuardRemoveSystemScope: apply then remove at system scope through the commands. A caller without
// administrator rights is refused and nothing changes. As root the drop-in goes, the system manifest is replaced
// with mode 0644, and guard.removed is logged in root's own Guard home. Under sudo root writes nothing below the
// home of the account that ran it: a root-owned chain head there would stop that account's hook from logging.
func TestGuardRemoveSystemScope(t *testing.T) {
	for _, sudo := range []bool{false, true} {
		t.Run(map[bool]string{false: "root", true: "sudo"}[sudo], func(t *testing.T) {
			dir, _ := guardHome(t, "enforce", "2.1.327")
			sysroot := t.TempDir()
			if code, _, errs := guardApplySystem(t, dir, sysroot, 0, "--scope", "system", "--client", "claude-code", "--yes"); code != cli.ExitOK {
				t.Fatalf("apply: exit %d; stderr:\n%s", code, errs)
			}
			before, system := tree(t, filepath.Join(dir, "home")), tree(t, sysroot)

			code, out, errs := guardRemoveSystem(t, dir, sysroot, 1000, false)
			if want := "secruna guard remove: " + apply.ErrNeedsAdmin.Error() + "\n"; code != cli.ExitUsage || out != "" || errs != want {
				t.Errorf("without rights: exit %d, stdout %q, stderr %q; want exit 2 and %q", code, out, errs, want)
			}
			if diff := cmp.Diff(system, tree(t, sysroot)); diff != "" {
				t.Fatalf("a refused remove changed the system files (-before +after):\n%s", diff)
			}

			code, out, errs = guardRemoveSystem(t, dir, sysroot, 0, sudo)
			if code != cli.ExitOK || errs != "" || !strings.Contains(out, "byte-identical: true") {
				t.Fatalf("remove: exit %d; stdout:\n%s\nstderr:\n%s", code, out, errs)
			}
			if left, err := filepath.Glob(filepath.Join(sysroot, "etc", "claude-code", "managed-settings.d", "*")); err != nil || len(left) != 0 {
				t.Errorf("managed drop-in left: %v, %v", left, err)
			}
			manifest := filepath.Join(sysroot, "etc", "secruna", "applied.json")
			info, err := os.Stat(manifest)
			if err != nil || info.Mode().Perm() != 0o644 {
				t.Fatalf("system manifest: %v, %v; want mode 0644", info, err)
			}
			var m apply.Manifest
			if data, err := os.ReadFile(manifest); err != nil || json.Unmarshal(data, &m) != nil || len(m.Installs) != 0 || m.Revision != 2 {
				t.Errorf("system manifest after remove (%v):\n%s", err, data)
			}
			logHome := filepath.Join(dir, "home", ".secruna")
			if sudo {
				logHome = filepath.Join(dir, "root", ".secruna")
				if diff := cmp.Diff(before, tree(t, filepath.Join(dir, "home"))); diff != "" {
					t.Errorf("root wrote in the home of the account that ran sudo (-before +after):\n%s", diff)
				}
				if !strings.Contains(out, "guard.removed was logged in "+logHome) {
					t.Errorf("the output does not say where guard.removed is:\n%s", out)
				}
			}
			if log := events(t, logHome); strings.Count(log, `"type":"guard.removed"`) != 1 || !strings.Contains(log, `"scope":"system"`) {
				t.Errorf("guard.removed not logged once in %s:\n%s", logHome, log)
			}
		})
	}
}

// TestSystemLogHome: only under sudo is the log home root's own, from the account record; a root account that
// cannot be resolved refuses, so that nothing is written in the home of the account that ran sudo.
func TestSystemLogHome(t *testing.T) {
	own, rootHome := filepath.Join(t.TempDir(), ".secruna"), t.TempDir()
	account := func(home string, err error) func(string) (*user.User, error) {
		return func(string) (*user.User, error) { return &user.User{Username: "root", HomeDir: home}, err }
	}
	for _, tc := range []struct {
		name, goos, sudo string
		lookup           func(string) (*user.User, error)
		want             string // "": refused
	}{
		{"no sudo", "linux", "", nil, own},
		{"windows", "windows", "dev", nil, own},
		{"sudo", "darwin", "dev", account(rootHome, nil), filepath.Join(rootHome, ".secruna")},
		{"no lookup", "linux", "dev", nil, ""},
		{"unknown account", "linux", "dev", account(rootHome, user.UnknownUserError("root")), ""},
		{"no home directory", "linux", "dev", account("", nil), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := apply.Identity{GOOS: tc.goos, Getenv: func(k string) string { return map[string]string{"SUDO_USER": tc.sudo}[k] }, LookupUser: tc.lookup}
			got, err := cli.SystemLogHome(id, own)
			if got != tc.want || (err != nil) != (tc.want == "") {
				t.Errorf("log home %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// TestGuardRemoveSystemRoot: at system scope the configuration root is the client's managed directory of B.2, never
// the file system root, so a manifest path elsewhere on the machine is refused by the root check.
func TestGuardRemoveSystemRoot(t *testing.T) {
	for _, client := range []string{"claude-code", "cursor", "codex", "other"} {
		got := cli.ConfigRoots(apply.Install{Client: client, Scope: "system"})
		if diff := cmp.Diff(apply.SystemRoots(client, runtime.GOOS), got); diff != "" || slices.Contains(got, string(filepath.Separator)) {
			t.Errorf("%s: system roots %v (-want +got):\n%s", client, got, diff)
		}
	}
}

// projectInstalls records one project-scope install of Claude Code in each of the repositories below dir in the
// manifest of the Guard home, and returns their settings files. This build's guard apply writes no project scope.
func projectInstalls(t *testing.T, dir string, repos ...string) []string {
	t.Helper()
	var plans []apply.InstallPlan
	var files []string
	for _, name := range repos {
		root := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Join(root, ".git"), 0o700); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(root, ".claude", "settings.json")
		files = append(files, file)
		plans = append(plans, apply.InstallPlan{
			Client: "claude-code", Surface: "any", Scope: "project", ProjectRoot: root, ClientVersion: "2.1.327",
			PolicyHash: "sha256:" + strings.Repeat("a", 64), Mode: "observe", TimeoutS: 120,
			Files: []apply.FilePlan{{Path: file, Root: root, Format: "json", Strategy: "merge_json", Elements: []apply.Element{
				{Path: []string{"permissions", "disableBypassPermissionsMode"}, Value: json.RawMessage(`"disable"`)},
			}}},
		})
	}
	n := 0
	res, err := apply.Apply(t.Context(), apply.Options{
		Home: filepath.Join(dir, "home", ".secruna"), StateHome: filepath.Join(dir, "home", ".secruna"), Version: "0.1.0",
		Binary: apply.Binary{Path: "/usr/local/bin/secruna", ResolvedPath: "/usr/local/bin/secruna", SHA256: "sha256:" + strings.Repeat("b", 64), InstallChannel: "homebrew"},
		Now:    func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
		NewID: func() string {
			n++
			return fmt.Sprintf("ins_01m81tnknme00r00%010d", n)
		},
	}, plans)
	if err != nil || res.Changed != len(repos) {
		t.Fatalf("project installs: %+v, %v", res, err)
	}
	return files
}

// TestGuardRemoveProjectScope: --scope project removes the installs of the repository around the working directory
// only; outside a repository it exits 2 and changes nothing. Without --scope every install goes.
func TestGuardRemoveProjectScope(t *testing.T) {
	exists := func(path string) bool { _, err := os.Lstat(path); return err == nil }
	for _, tc := range []struct {
		name, cwd string
		args      []string
		code      int
		left      []bool // the settings of acme and other are still there
	}{
		{"root", "acme", []string{"--scope", "project"}, cli.ExitOK, []bool{false, true}},
		{"directory below", "other/docs", []string{"--scope", "project"}, cli.ExitOK, []bool{true, false}},
		{"no repository", "plain", []string{"--scope", "project"}, cli.ExitUsage, []bool{true, true}},
		{"every scope", "acme", nil, cli.ExitOK, []bool{false, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := guardHome(t, "observe", "2.1.327")
			files := projectInstalls(t, dir, "acme", "other")
			cwd := filepath.Join(dir, filepath.FromSlash(tc.cwd))
			if err := os.MkdirAll(cwd, 0o700); err != nil {
				t.Fatal(err)
			}
			t.Chdir(cwd)
			code, out, errs := guardRemove(t, tc.args...)
			if code != tc.code || (code != cli.ExitOK) != strings.Contains(errs, "not in a repository") {
				t.Fatalf("exit %d; stdout:\n%s\nstderr:\n%s", code, out, errs)
			}
			if diff := cmp.Diff(tc.left, []bool{exists(files[0]), exists(files[1])}); diff != "" {
				t.Errorf("settings left (-want +got):\n%s\n%s", diff, out)
			}
		})
	}
}

// TestGuardRemoveCursorRoots: a Cursor install is below two roots when XDG_CONFIG_HOME is set: the hooks in
// ~/.cursor and the CLI configuration in $XDG_CONFIG_HOME/cursor. Both files are restored.
func TestGuardRemoveCursorRoots(t *testing.T) {
	dir, _ := guardHome(t, "enforce", "2.1.327")
	xdg, bin := filepath.Join(dir, "xdg"), t.TempDir()
	t.Setenv("CURSOR_CONFIG_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("PATH", bin)
	script(t, filepath.Join(bin, "cursor"), "echo 3.21.18\n")
	hooks, config := filepath.Join(dir, "home", ".cursor", "hooks.json"), filepath.Join(xdg, "cursor", "cli-config.json")
	original := map[string]string{hooks: "{\"version\": 1, \"hooks\": {}}\n", config: "{\n  \"version\": 1\n}\n"}
	for path, data := range original {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	exe := filepath.Join(bin, "secruna") // a Cursor hook names a binary called secruna, which this test binary is not
	script(t, exe, "exit 0\n")
	var stdout, stderr bytes.Buffer
	ctx := cli.WithExecutable(cli.WithCaller(t.Context(), typist(&codeTerm{}), false), exe)
	if code := cli.Run(ctx, []string{"guard", "apply", "--client", "cursor"}, &stdout, &stderr, cli.Build{Version: "0.1.0"}); code != cli.ExitOK {
		t.Fatalf("apply: exit %d; stderr:\n%s", code, &stderr)
	}
	if applied, err := os.ReadFile(config); err != nil || !bytes.Contains(applied, []byte("deny")) {
		t.Fatalf("apply did not write %s (%v):\n%s", config, err, applied)
	}
	code, out, errs := guardRemove(t, "--client", "cursor", "--scope", "user")
	if code != cli.ExitOK || !strings.Contains(out, "byte-identical: true") {
		t.Fatalf("remove: exit %d; stdout:\n%s\nstderr:\n%s", code, out, errs)
	}
	for path, want := range original {
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Errorf("%s not restored (%v):\n%s", path, err, got)
		}
	}
}
