// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/policies"
)

// sysFixture is a machine below one temporary directory: Root holds /etc, the Library and the homes of root and dev.
type sysFixture struct {
	root, rootHome, devHome string
	chowned                 *[]string
}

func newSysFixture(t *testing.T) sysFixture {
	t.Helper()
	r := t.TempDir()
	s := sysFixture{root: r, rootHome: filepath.Join(r, "root"), devHome: filepath.Join(r, "home", "dev"), chowned: &[]string{}}
	for _, d := range []string{s.rootHome, s.devHome} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// identity is sudo run by dev: euid as given, SUDO_USER=dev, HOME of root. dev's account maps to this test
// process's own uid and gid, so that the chown of dev's state also works when the test does not run as root.
func (s sysFixture) identity(euid int) Identity {
	env := map[string]string{"SUDO_USER": "dev", "HOME": s.rootHome, "USER": "root"}
	return Identity{
		GOOS: "linux", Euid: euid, Getenv: func(k string) string { return env[k] },
		LookupUser: func(name string) (*user.User, error) {
			if name != "dev" {
				return nil, user.UnknownUserError(name)
			}
			return &user.User{Username: "dev", Uid: strconv.Itoa(os.Getuid()), Gid: strconv.Itoa(os.Getgid()), HomeDir: s.devHome}, nil
		},
	}
}

// systemPlan compiles the baseline for the Claude Code system drop-in on Linux and moves its path below Root.
func (s sysFixture) systemPlan(t *testing.T) InstallPlan {
	return s.systemPlanOS(t, "linux")
}

func (s sysFixture) systemPlanOS(t *testing.T, goos string) InstallPlan {
	t.Helper()
	data, err := policies.Files.ReadFile("baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Parse(data, policy.Options{File: "baseline", Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	doc.Mode = policy.ModeEnforce
	c, err := policy.Compile(policy.Merge([]policy.Source{{Doc: doc}}, policy.MergeOptions{}), policy.CompileOptions{
		Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: map[string]string{"baseline": policy.Digest(data)},
	})
	if err != nil {
		t.Fatal(err)
	}
	o := compile.ClaudeOptions{OS: goos, Scope: "system", StateHome: "/var/lib/secruna", BinaryPath: "/usr/local/bin/secruna"}
	if goos == "darwin" {
		o.StateHome = "/var/db/secruna"
	}
	if err := json.Unmarshal(readTestdata(t, "apply/scopes.json"), &o.BuiltinScopes); err != nil {
		t.Fatal(err)
	}
	p, err := compile.ClaudeCode(c, o)
	if err != nil {
		t.Fatal(err)
	}
	if p.Path != claudeFileTier(goos)+"/managed-settings.d/50-secruna.json" {
		t.Fatalf("system drop-in path %q", p.Path)
	}
	ip := FromClaude(p, c, "system", "", "2.1.300", "")
	ip.Files[0].Path = filepath.Join(s.root, filepath.FromSlash(p.Path))
	ip.Files[0].Root = filepath.Dir(ip.Files[0].Path)
	return ip
}

func (s sysFixture) options(t *testing.T, euid int, files map[string]string) (SystemOptions, Options) {
	t.Helper()
	env := managedFixtureAt(t, s.root, "linux", files, "")
	f := fixture{}
	opt := f.options()
	opt.Home, opt.StateHome = "", "/var/lib/secruna"
	// Chown to root is real only when the test runs as root; otherwise it is recorded in s.chowned.
	chown := func(path string, uid, gid int) error {
		*s.chowned = append(*s.chowned, fmt.Sprintf("%s %d:%d", strings.TrimPrefix(path, s.root), uid, gid))
		if os.Geteuid() == 0 {
			return os.Lchown(path, uid, gid)
		}
		return nil
	}
	return SystemOptions{Identity: s.identity(euid), Root: s.root, Managed: env, Chown: chown}, opt
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	err := filepath.WalkDir(dir, func(p string, _ os.DirEntry, err error) error {
		if err == nil && p != dir {
			out = append(out, strings.TrimPrefix(p, dir))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestSystemScopeRefusedWithoutAdmin: --scope system as a non-root user fails with exactly the §11.1 message and writes nothing.
func TestSystemScopeRefusedWithoutAdmin(t *testing.T) {
	s := newSysFixture(t)
	sys, opt := s.options(t, 1000, nil)
	_, err := System(context.Background(), sys, opt, []InstallPlan{s.systemPlan(t)})
	const want = "system scope needs administrator rights; re-run with sudo, or use --scope user"
	if err == nil || err.Error() != want || !errors.Is(err, ErrNeedsAdmin) {
		t.Fatalf("err = %v, want exactly %q", err, want)
	}
	if got := entries(t, filepath.Join(s.root, "etc")); len(got) != 0 {
		t.Errorf("a refused apply wrote %v", got)
	}
	// The identity of this test process: refused unless it really is root.
	if runtime.GOOS != "windows" {
		err := RequireAdmin(ProcessIdentity(nil))
		if os.Geteuid() != 0 && (err == nil || err.Error() != want) {
			t.Errorf("non-root process: err = %v, want %q", err, want)
		}
		if os.Geteuid() == 0 && err != nil {
			t.Errorf("root process refused: %v", err)
		}
	}
	// Windows without an elevated token is refused with the same text.
	win := Identity{GOOS: "windows", Euid: -1, Elevated: func() bool { return false }, Getenv: func(string) string { return "" }}
	if err := RequireAdmin(win); err == nil || err.Error() != want {
		t.Errorf("windows not elevated: err = %v", err)
	}
}

// TestSystemScopeRootInstall: run as root with SUDO_USER=dev, the system install writes /etc/secruna/applied.json
// with mode 0644 (owned by root when the test runs as root) and the Guard home resolves to dev's home, not root's.
func TestSystemScopeRootInstall(t *testing.T) {
	s := newSysFixture(t)
	sys, opt := s.options(t, 0, nil)
	plan := s.systemPlan(t)
	res, err := System(context.Background(), sys, opt, []InstallPlan{plan})
	if err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(s.root, "etc", "secruna", "applied.json")
	info, err := os.Stat(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Errorf("manifest mode %04o, want 0644", info.Mode().Perm())
	}
	if diff := cmp.Diff([]string{filepath.FromSlash("/etc/secruna/applied.json") + " 0:0"}, *s.chowned); diff != "" {
		t.Errorf("chown calls (-want +got):\n%s", diff)
	}
	if uid, ok := fileUID(info); ok && os.Geteuid() == 0 && uid != 0 {
		t.Errorf("manifest owned by uid %d, want root", uid)
	}
	data, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(res.Manifest), string(data)); diff != "" {
		t.Errorf("system manifest differs from the apply result (-want +got):\n%s", diff)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil || len(m.Installs) != 1 || m.Installs[0].Scope != "system" {
		t.Fatalf("manifest %s: %v", data, err)
	}
	if _, err := os.Stat(plan.Files[0].Path); err != nil {
		t.Errorf("drop-in not written: %v", err)
	}
	drop, _ := os.ReadFile(plan.Files[0].Path)
	if !strings.Contains(string(drop), `"/var/lib/secruna"`) {
		t.Errorf("the registration does not carry the system state root as --home")
	}
	if got := entries(t, s.rootHome); len(got) != 0 {
		t.Errorf("root's home was written: %v", got)
	}
	home, err := ResolveHome(s.identity(0))
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(s.devHome, ".secruna"); home.Dir != want || home.UID != os.Getuid() {
		t.Errorf("home = %+v, want %s owned by dev", home, want)
	}
	if !strings.Contains(res.Output, "/etc/secruna/applied.json") {
		t.Errorf("output does not name the system manifest:\n%s", res.Output)
	}
}

// TestResolveHomeForSudoUser: SECRUNA_HOME is resolved for SUDO_USER; without sudo it is the caller's own.
func TestResolveHomeForSudoUser(t *testing.T) {
	s := newSysFixture(t)
	id := s.identity(0)
	id.LookupUser = func(string) (*user.User, error) { return nil, errors.New("no account database") }
	if _, err := ResolveHome(id); err == nil {
		t.Error("an unknown SUDO_USER resolved a home; want a refusal")
	}
	plain := Identity{GOOS: "linux", Euid: 1000, Getenv: func(k string) string {
		return map[string]string{"HOME": s.devHome, "SECRUNA_HOME": filepath.Join(s.devHome, "guard")}[k]
	}}
	home, err := ResolveHome(plain)
	if err != nil || home.Dir != filepath.Join(s.devHome, "guard") {
		t.Errorf("home = %+v, %v", home, err)
	}
	plain.Getenv = func(k string) string { return map[string]string{"SECRUNA_HOME": "relative/dir"}[k] }
	if _, err := ResolveHome(plain); err == nil {
		t.Error("a relative SECRUNA_HOME was accepted")
	}
}

// TestSystemScopeEmitFragment: with an active MDM source without merge, the Claude Code system apply refuses; with
// --emit-fragment it writes the drop-in content to state/managed-fragment/claude-code.json and no drop-in.
func TestSystemScopeEmitFragment(t *testing.T) {
	ctx := context.Background()
	s := newSysFixture(t)
	files := map[string]string{macMDM: "claude-mdm.plist.json"}
	sys, opt := s.options(t, 0, files)
	sys.Identity.GOOS, sys.Managed.OS = "darwin", "darwin"
	plan := s.systemPlanOS(t, "darwin")
	_, err := System(ctx, sys, opt, []InstallPlan{plan})
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "discarded_by_managed_precedence") || !strings.Contains(err.Error(), "--emit-fragment") {
		t.Fatalf("err = %v, want a discarded_by_managed_precedence refusal naming --emit-fragment", err)
	}
	if _, err := os.Stat(plan.Files[0].Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the drop-in was written despite the refusal: %v", err)
	}

	sys.EmitFragment = true
	res, err := System(ctx, sys, opt, []InstallPlan{plan})
	if err != nil {
		t.Fatal(err)
	}
	frag := filepath.Join(s.devHome, ".secruna", "state", "managed-fragment", "claude-code.json")
	got, err := os.ReadFile(frag)
	if err != nil {
		t.Fatal(err)
	}
	want, err := MergeJSON(ctx, "drop-in", []byte("{}\n"), plan.Files[0].Elements, nil)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(want.Data), string(got)); diff != "" {
		t.Errorf("fragment is not the drop-in content (-want +got):\n%s", diff)
	}
	var v map[string]any
	if err := json.Unmarshal(got, &v); err != nil || v["hooks"] == nil {
		t.Errorf("fragment is not a JSON settings object with hooks: %v", err)
	}
	if _, err := os.Stat(plan.Files[0].Path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("--emit-fragment wrote the drop-in: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.root, "etc", "secruna", "applied.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("--emit-fragment wrote a manifest: %v", err)
	}
	if !strings.Contains(res.Output, "state/managed-fragment/claude-code.json") {
		t.Errorf("output does not name the fragment:\n%s", res.Output)
	}
}

// fileUID is the owner of a file on Unix (the Uid of its stat record); ok is false where there is none.
func fileUID(info os.FileInfo) (uint64, bool) {
	v := reflect.ValueOf(info.Sys())
	if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return 0, false
	}
	f := v.Elem().FieldByName("Uid")
	if !f.IsValid() || !f.CanUint() {
		return 0, false
	}
	return f.Uint(), true
}

func TestSystemManagedIdentity(t *testing.T) {
	for _, name := range []string{"empty", "different OS", "unknown OS", "remote", "user MDM", "relocated remote"} {
		t.Run(name, func(t *testing.T) {
			s := newSysFixture(t)
			sys, opt := s.options(t, 0, nil)
			goos := "linux"
			wantGap := false
			switch name {
			case "empty":
				sys.Managed = ManagedEnv{}
			case "different OS":
				sys.Managed.OS = "darwin"
			case "unknown OS":
				sys.Identity.GOOS, sys.Managed.OS = "unknown", "unknown"
			case "remote", "user MDM", "relocated remote":
				wantGap = true
				path := "/home/dev/.claude/remote-settings.json"
				if name == "user MDM" {
					goos = "darwin"
					path = "/Library/Managed Preferences/dev/com.anthropic.claudecode.plist"
				}
				if name == "relocated remote" {
					path = "/home/dev/custom/remote-settings.json"
					getenv := sys.Identity.Getenv
					sys.Identity.Getenv = func(k string) string {
						if k == "CLAUDE_CONFIG_DIR" {
							return filepath.Join(s.devHome, "custom")
						}
						if k == "SECRUNA_HOME" {
							return filepath.Join(s.devHome, "guard")
						}
						return getenv(k)
					}
				}
				sys.Identity.GOOS = goos
				// These deliberately name another account; System must bind discovery to dev.
				sys.Managed = managedFixtureAt(t, s.root, goos, map[string]string{path: "claude-mdm.plist.json"}, "")
			}
			_, err := System(context.Background(), sys, opt, []InstallPlan{s.systemPlanOS(t, goos)})
			if !errors.Is(err, ErrRefused) || wantGap && !strings.Contains(err.Error(), GapDiscarded) {
				t.Fatalf("expected managed-source refusal, got %v", err)
			}
			if got := entries(t, filepath.Join(s.root, "etc")); len(got) != 0 {
				t.Errorf("refused install wrote system files: %v", got)
			}
		})
	}
}

func TestSystemOwnedDropIn(t *testing.T) {
	for _, name := range []string{"foreign", "copied registration", "modified", "reapply", "appears at confirmation", "appears at recheck"} {
		t.Run(name, func(t *testing.T) {
			s := newSysFixture(t)
			sys, opt := s.options(t, 0, nil)
			plan := s.systemPlan(t)
			path := plan.Files[0].Path
			writeForeign := func() {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("{}\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			switch name {
			case "foreign":
				writeForeign()
			case "copied registration":
				writeForeign()
				m, err := MergeJSON(context.Background(), path, []byte("{}\n"), plan.Files[0].Elements, nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, m.Data, 0o644); err != nil {
					t.Fatal(err)
				}
			case "modified", "reapply":
				if _, err := System(context.Background(), sys, opt, []InstallPlan{plan}); err != nil {
					t.Fatal(err)
				}
				if name == "modified" {
					writeForeign()
				}
			case "appears at confirmation":
				opt.Confirm = func(string) bool { writeForeign(); return true }
			case "appears at recheck":
				written := false
				opt.fault = func(step, _ string) error {
					if step == stepRecheck && !written {
						writeForeign()
						written = true
					}
					return nil
				}
			}
			before, _ := os.ReadFile(path)
			manifest := filepath.Join(s.root, "etc/secruna/state/applied.json")
			prior, _ := os.ReadFile(manifest)
			res, err := System(context.Background(), sys, opt, []InstallPlan{plan})
			if name == "reapply" {
				if err != nil || res.Changed != 0 {
					t.Fatalf("reapply: changed=%d, err=%v", res.Changed, err)
				}
				return
			}
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("expected foreign-file refusal, got %v", err)
			}
			if strings.HasPrefix(name, "appears") {
				before = []byte("{}\n")
			}
			after, _ := os.ReadFile(path)
			if string(after) != string(before) {
				t.Error("foreign file changed")
			}
			current, _ := os.ReadFile(manifest)
			if string(current) != string(prior) {
				t.Error("refusal changed the manifest")
			}
		})
	}
}

// TestSystemScopeCodexPrecedence: the pre-write checks cover every client of the apply, not only Claude Code. A
// legacy managed_config.toml that overrides a Guard requirement (V7) refuses the system apply before anything is
// written; with --emit-fragment the requirements fragment is written to state/managed-fragment/codex.toml.
func TestSystemScopeCodexPrecedence(t *testing.T) {
	ctx := context.Background()
	s := newSysFixture(t)
	sys, opt := s.options(t, 0, map[string]string{"/etc/codex/managed_config.toml": "codex-managed_config.toml"})
	sys.CodexTables = codexGuardTables()
	plan := s.systemPlan(t)
	plans := []InstallPlan{plan, {Client: "codex", Scope: "system"}}
	_, err := System(ctx, sys, opt, plans)
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "codex") || !strings.Contains(err.Error(), GapDiscarded) {
		t.Fatalf("err = %v, want a codex %s refusal", err, GapDiscarded)
	}
	if got := entries(t, filepath.Join(s.root, "etc", "secruna")); len(got) != 0 {
		t.Errorf("a refused apply wrote %v", got)
	}
	if _, err := os.Stat(plan.Files[0].Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the drop-in was written despite the refusal: %v", err)
	}

	sys.EmitFragment = true
	res, err := System(ctx, sys, opt, plans)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(s.devHome, ".secruna", "state", "managed-fragment", "codex.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(CodexFragment(codexGuardTables())), string(got)); diff != "" {
		t.Errorf("codex fragment (-want +got):\n%s", diff)
	}
	if _, err := os.Stat(plan.Files[0].Path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("--emit-fragment wrote the drop-in: %v", err)
	}
	if !strings.Contains(res.Output, "state/managed-fragment/codex.toml") {
		t.Errorf("output does not name the fragment:\n%s", res.Output)
	}
}

// TestSystemScopePostWriteChecks: the checks run again after writing, and a registration that is not in the file
// the client reads (V11 modified) or a managed source that now discards the drop-in (V2) fails the apply instead of
// printing a warning and reporting success.
func TestSystemScopePostWriteChecks(t *testing.T) {
	for _, tc := range []struct{ name, id, gap, goos string }{
		{"V11 modified", "V11", GapModified, "linux"},
		{"V2 discarded", "V2", GapDiscarded, "darwin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSysFixture(t)
			var files map[string]string
			if tc.id == "V2" {
				files = map[string]string{macMDM: "claude-mdm-merge.plist.json"}
			}
			sys, opt := s.options(t, 0, files)
			sys.Identity.GOOS, sys.Managed.OS = tc.goos, tc.goos
			plan := s.systemPlanOS(t, tc.goos)
			written := false
			plist := sys.Managed.Plist
			sys.Managed.Plist = func(ctx context.Context, path string) ([]byte, error) {
				if written {
					return []byte(`{"permissions":{}}`), nil // the MDM profile changed: no merge any more
				}
				return plist(ctx, path)
			}
			opt.Log = func(context.Context, event.Applied) error {
				written = true
				if tc.id == "V11" {
					return os.WriteFile(plan.Files[0].Path, []byte("{}\n"), 0o644)
				}
				return nil
			}
			_, err := System(context.Background(), sys, opt, []InstallPlan{plan})
			if !written {
				t.Fatalf("the apply never reached the write: %v", err)
			}
			if err == nil || !strings.Contains(err.Error(), tc.id+" ") || !strings.Contains(err.Error(), tc.gap) {
				t.Fatalf("err = %v, want a post-write failure naming %s %s", err, tc.id, tc.gap)
			}
		})
	}
}
