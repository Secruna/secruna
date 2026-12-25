// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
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
		Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Downgrades: policy.BuiltinDowngrades, Digests: map[string]string{"baseline": policy.Digest(data)},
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

// TestSystemScopeClientFloor checks B.9 before either fragment emission or any
// system directory creation, including when a later plan is below the floor.
func TestSystemScopeClientFloor(t *testing.T) {
	for _, mode := range []string{"observe", "enforce"} {
		for _, allow := range []bool{false, true} {
			for _, emit := range []bool{false, true} {
				for _, dry := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/allow=%t/emit=%t/dry=%t", mode, allow, emit, dry), func(t *testing.T) {
						s := newSysFixture(t)
						sys, opt := s.options(t, 0, nil)
						sys.EmitFragment, opt.DryRun, opt.AllowFailOpen = emit, dry, allow
						plan := s.systemPlan(t)
						plan.Mode = mode
						old := plan
						old.ClientVersion = "2.1.270"
						before := entries(t, s.root)
						res, err := System(t.Context(), sys, opt, []InstallPlan{plan, old})
						if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "upgrade Claude Code to 2.1.274 or later") {
							t.Errorf("err = %v; want the upgrade refusal", err)
						}
						if res.Output != "" || len(res.Manifest) != 0 || res.Changed != 0 {
							t.Error("refused apply returned output, a manifest or changed files")
						}
						if diff := cmp.Diff(before, entries(t, s.root)); diff != "" {
							t.Errorf("refused apply created entries (-before +after):\n%s", diff)
						}
					})
				}
			}
		}
	}
}

// TestSystemScopeRootInstall: run as root with SUDO_USER=dev, the system install writes /etc/secruna/applied.json
// with mode 0644 (owned by root when the test runs as root). Managed-source discovery uses dev's resolved home;
// hook registrations carry the system state root (guard-runtime §2.1 rule 6).
func TestSystemScopeRootInstall(t *testing.T) {
	t.Logf("real effective uid=%d; root ownership assertions active=%t", os.Geteuid(), os.Geteuid() == 0)
	s := newSysFixture(t)
	sys, opt := s.options(t, 0, nil)
	plan := s.systemPlan(t)
	res, err := System(context.Background(), sys, opt, []InstallPlan{plan})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Output, "note: guard.applied is not logged for a system install\n") {
		t.Errorf("output does not say that the event log has no record of the install:\n%s", res.Output)
	}
	manifest := filepath.Join(s.root, "etc", "secruna", "applied.json")
	info, err := os.Stat(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Errorf("manifest mode %04o, want 0644", info.Mode().Perm())
	}
	wantChown := []string{filepath.FromSlash("/var/lib/secruna/users") + " 0:0", filepath.FromSlash("/etc/secruna/applied.json") + " 0:0"}
	if diff := cmp.Diff(wantChown, *s.chowned); diff != "" {
		t.Errorf("chown calls (-want +got):\n%s", diff)
	}
	// The hook runs as each user below <state root>/users/<uid>; apply creates users root-owned, mode 1733 (B.11).
	users, err := os.Lstat(filepath.Join(s.root, "var", "lib", "secruna", "users"))
	if err != nil || !users.IsDir() || users.Mode().Perm() != 0o733 || users.Mode()&os.ModeSticky == 0 {
		t.Errorf("users directory = %v, %v; want a sticky directory with mode 1733", users, err)
	} else if uid, ok := fileUID(users); os.Geteuid() == 0 && (!ok || uid != 0) {
		t.Errorf("users directory owner = %d, known = %t; want root", uid, ok)
	}
	if got := entries(t, filepath.Join(s.root, "var", "lib", "secruna", "users")); len(got) != 0 {
		t.Errorf("apply created per-user state as root: %v; the user's first command creates it", got)
	}
	if uid, ok := fileUID(info); os.Geteuid() == 0 && (!ok || uid != 0) {
		t.Errorf("manifest owner = %d, known = %t; want root", uid, ok)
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
	if m.StateHome != "/var/lib/secruna" {
		t.Errorf("manifest state_home = %q, want the system state root", m.StateHome)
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
	// Exercise the resolved home through System: a higher-priority source in the
	// invoking user's account must refuse a second install, even though root has none.
	remote := filepath.Join(s.devHome, ".claude", "remote-settings.json")
	mustMkdir(t, filepath.Dir(remote))
	if err := os.WriteFile(remote, []byte(`{"permissions":{"deny":["Bash(*)"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	before := entries(t, s.root)
	res, err = System(t.Context(), sys, opt, []InstallPlan{plan})
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), GapDiscarded) || !strings.Contains(err.Error(), "--emit-fragment") {
		t.Fatalf("invoking user's managed source: %v; want a precedence refusal with the fragment remedy", err)
	}
	if res.Changed != 0 || len(res.Manifest) != 0 || res.Output != "" {
		t.Error("refused install returned changes, a manifest or output")
	}
	if diff := cmp.Diff(before, entries(t, s.root)); diff != "" {
		t.Errorf("refused install created entries (-before +after):\n%s", diff)
	}
	for _, file := range []struct{ path, want string }{{manifest, string(data)}, {plan.Files[0].Path, string(drop)}} {
		if got := readFile(t, file.path); string(got) != file.want {
			t.Errorf("refused install changed %s", file.path)
		}
	}
}

// TestSystemScopeStateHome: a system install registers the system state root as --home, never the home of the
// account that ran sudo or of the invoking user, and never writes through a users directory it does not own.
func TestSystemScopeStateHome(t *testing.T) {
	for _, name := range []string{"root home", "invoking user home", "empty", "users is a link", "users is a file"} {
		t.Run(name, func(t *testing.T) {
			s := newSysFixture(t)
			sys, opt := s.options(t, 0, nil)
			users := filepath.Join(s.root, "var", "lib", "secruna", "users")
			switch name {
			case "root home":
				opt.StateHome = filepath.Join(s.rootHome, ".secruna")
			case "invoking user home":
				opt.StateHome = filepath.Join(s.devHome, ".secruna")
			case "empty":
				opt.StateHome = ""
			case "users is a link", "users is a file":
				if err := os.MkdirAll(filepath.Dir(users), 0o755); err != nil {
					t.Fatal(err)
				}
				var err error
				if name == "users is a link" {
					err = os.Symlink(s.devHome, users)
				} else {
					err = os.WriteFile(users, nil, 0o600)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			plan := s.systemPlan(t)
			_, err := System(context.Background(), sys, opt, []InstallPlan{plan})
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("err = %v, want a refusal", err)
			}
			if _, err := os.Stat(plan.Files[0].Path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the drop-in was written despite the refusal: %v", err)
			}
			if got := entries(t, filepath.Join(s.root, "etc")); len(got) != 0 {
				t.Errorf("a refused apply wrote %v", got)
			}
			for _, home := range []string{s.rootHome, s.devHome} {
				if got := entries(t, home); len(got) != 0 {
					t.Errorf("a refused apply wrote below %s: %v", home, got)
				}
			}
		})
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

// TestSystemScopeFragmentConfirmation checks that all fragment writes follow a
// single confirmation, and that dry runs never confirm (guard-runtime §10.2).
func TestSystemScopeFragmentConfirmation(t *testing.T) {
	for _, tc := range []struct{ accept, dry bool }{{false, false}, {true, false}, {false, true}} {
		t.Run(fmt.Sprintf("accept=%t/dry=%t", tc.accept, tc.dry), func(t *testing.T) {
			s := newSysFixture(t)
			sys, opt := s.options(t, 0, nil)
			sys.EmitFragment, opt.DryRun = true, tc.dry
			plan := s.systemPlan(t)
			before := entries(t, s.root)
			calls := 0
			opt.Confirm = func(summary string) bool {
				calls++
				if !strings.Contains(summary, "managed-fragment") || !strings.Contains(summary, "claude-code.json") {
					t.Errorf("confirmation does not name the fragment: %s", summary)
				}
				if diff := cmp.Diff(before, entries(t, s.root)); diff != "" {
					t.Errorf("wrote before confirmation (-before +after):\n%s", diff)
				}
				return tc.accept
			}
			_, err := System(t.Context(), sys, opt, []InstallPlan{plan})
			if !tc.accept && !tc.dry {
				if !errors.Is(err, ErrNotConfirmed) {
					t.Errorf("err = %v; want confirmation refusal", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if tc.dry && calls != 0 || !tc.dry && calls != 1 {
				t.Errorf("confirm called %d times, dry=%t", calls, tc.dry)
			}
			if tc.dry || !tc.accept {
				if diff := cmp.Diff(before, entries(t, s.root)); diff != "" {
					t.Errorf("refused or dry apply created entries (-before +after):\n%s", diff)
				}
			}
		})
	}
}

// TestSystemScopeEmitFragment: with an active MDM source without merge, the Claude Code system apply refuses; with
// --emit-fragment it writes the drop-in content to state/managed-fragment/claude-code.json and no drop-in.
func TestSystemScopeEmitFragment(t *testing.T) {
	ctx := context.Background()
	s := newSysFixture(t)
	files := map[string]string{macMDM: "claude-mdm.plist.json"}
	sys, opt := s.options(t, 0, files)
	sys.Identity.GOOS, sys.Managed.OS, opt.StateHome = "darwin", "darwin", "/var/db/secruna"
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
	if !strings.Contains(res.Output, "state/managed-fragment/claude-code.json") || !strings.Contains(res.Output, string(got)) {
		t.Errorf("output does not name and print the fragment:\n%s", res.Output)
	}
	// The run as root under sudo wrote below dev's home (the fragment), so an empty home of root is not vacuous.
	if got := entries(t, s.rootHome); len(got) != 0 {
		t.Errorf("root's home was written: %v", got)
	}
}

// TestSystemScopeEmitFragmentWithoutDiscard: --emit-fragment emits the fragment also when no managed source discards
// the drop-in, and then too it writes no drop-in, no manifest and no system state; Guard's state stays in the home
// of the account that ran sudo, never root's.
func TestSystemScopeEmitFragmentWithoutDiscard(t *testing.T) {
	s := newSysFixture(t)
	sys, opt := s.options(t, 0, nil)
	sys.EmitFragment = true
	plan := s.systemPlan(t)
	res, err := System(context.Background(), sys, opt, []InstallPlan{plan})
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(s.devHome, ".secruna", "state", "managed-fragment", "claude-code.json"))
	if err != nil {
		t.Fatalf("no fragment in the invoking user's home: %v", err)
	}
	if !strings.Contains(res.Output, string(got)) {
		t.Errorf("output does not print the fragment:\n%s", res.Output)
	}
	for _, d := range []string{filepath.Join(s.root, "etc"), filepath.Join(s.root, "var"), s.rootHome} {
		if got := entries(t, d); len(got) != 0 {
			t.Errorf("--emit-fragment wrote below %s: %v", d, got)
		}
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
					goos, opt.StateHome = "darwin", "/var/db/secruna"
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
	plans := []InstallPlan{plan, {Client: "codex", Scope: "system", Mode: "enforce", ClientVersion: "0.171.0"}}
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
			if tc.goos == "darwin" {
				opt.StateHome = "/var/db/secruna"
			}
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

// TestSystemScopeEmitFragmentDryRun: --dry-run with --emit-fragment names the fragment it would write and writes
// nothing, neither the fragment nor its directories.
func TestSystemScopeEmitFragmentDryRun(t *testing.T) {
	s := newSysFixture(t)
	sys, opt := s.options(t, 0, map[string]string{macMDM: "claude-mdm.plist.json"})
	sys.Identity.GOOS, sys.Managed.OS, opt.StateHome = "darwin", "darwin", "/var/db/secruna"
	sys.EmitFragment, opt.DryRun = true, true
	res, err := System(context.Background(), sys, opt, []InstallPlan{s.systemPlanOS(t, "darwin")})
	if err != nil {
		t.Fatal(err)
	}
	if got := entries(t, s.devHome); len(got) != 0 {
		t.Errorf("a dry run wrote below the home: %v", got)
	}
	if got := entries(t, filepath.Join(s.root, "etc")); len(got) != 0 {
		t.Errorf("a dry run wrote system files: %v", got)
	}
	if !strings.Contains(res.Output, "would be written to") || !strings.Contains(res.Output, "state/managed-fragment/claude-code.json") {
		t.Errorf("dry-run output does not name the fragment it would write:\n%s", res.Output)
	}
}

// TestSystemScopeSudoHome: under sudo a SECRUNA_HOME that sudo kept is used only when it lies inside the invoking
// account's home directory; anything else refuses, because root would create and chown files there for that account.
func TestSystemScopeSudoHome(t *testing.T) {
	s := newSysFixture(t)
	for _, tc := range []struct {
		name, home string
		ok         bool
	}{
		{"inside the account home", filepath.Join(s.devHome, "guard"), true},
		{"the account home itself", s.devHome, false},
		{"outside the account home", filepath.Join(s.root, "srv", "guard"), false},
		{"escapes the account home", s.devHome + "/../other/guard", false},
		{"root's home", filepath.Join(s.rootHome, ".secruna"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := s.identity(0)
			getenv := id.Getenv
			id.Getenv = func(k string) string {
				if k == "SECRUNA_HOME" {
					return tc.home
				}
				return getenv(k)
			}
			home, err := ResolveHome(id)
			if tc.ok != (err == nil) {
				t.Fatalf("ResolveHome(%s) = %+v, %v; want ok %v", tc.home, home, err, tc.ok)
			}
			if !tc.ok && !errors.Is(err, ErrRefused) {
				t.Errorf("err = %v, want ErrRefused", err)
			}
		})
	}
}

// TestSystemScopeFragmentTarget: the fragment that root writes for the invoking account replaces a symbolic link
// at its name instead of writing through it, and a directory on its path that belongs to neither the account nor
// root refuses before anything is written.
func TestSystemScopeFragmentTarget(t *testing.T) {
	for _, name := range []string{"link at the file name", "directory of another account", "owner unknown"} {
		t.Run(name, func(t *testing.T) {
			s := newSysFixture(t)
			sys, opt := s.options(t, 0, map[string]string{macMDM: "claude-mdm.plist.json"})
			sys.Identity.GOOS, sys.Managed.OS, opt.StateHome = "darwin", "darwin", "/var/db/secruna"
			sys.EmitFragment = true
			fragDir := filepath.Join(s.devHome, ".secruna", "state", "managed-fragment")
			mustMkdir(t, fragDir)
			victim := filepath.Join(s.devHome, "victim.json")
			if err := os.WriteFile(victim, []byte("keep\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			frag := filepath.Join(fragDir, "claude-code.json")
			if err := os.Symlink(filepath.Join("..", "..", "..", "victim.json"), frag); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "directory of another account":
				opt.owner = func(fs.FileInfo) (int, bool) { return os.Getuid() + 1, true }
			case "owner unknown":
				opt.owner = func(fs.FileInfo) (int, bool) { return 0, false }
			}
			_, err := System(context.Background(), sys, opt, []InstallPlan{s.systemPlanOS(t, "darwin")})
			if got, rerr := os.ReadFile(victim); rerr != nil || string(got) != "keep\n" {
				t.Errorf("the link target was written (%d bytes), %v", len(got), rerr)
			}
			info, lerr := os.Lstat(frag)
			if name == "link at the file name" {
				if err != nil || lerr != nil || !info.Mode().IsRegular() {
					t.Fatalf("err = %v; fragment %v, %v; want a regular fragment file in place of the link", err, info, lerr)
				}
				return
			}
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("err = %v, want a refusal", err)
			}
			if lerr != nil || info.Mode()&fs.ModeSymlink == 0 {
				t.Errorf("a refused fragment write replaced the link: %v, %v", info, lerr)
			}
		})
	}
}

// TestSystemScopeUnsafeSystemDir: an existing system directory or its state directory that group or others may
// write refuses the apply before anything is written (§11.1 step 7.1).
func TestSystemScopeUnsafeSystemDir(t *testing.T) {
	for _, sub := range []string{"", "state"} {
		t.Run("dir "+sub, func(t *testing.T) {
			s := newSysFixture(t)
			sys, opt := s.options(t, 0, nil)
			dir := filepath.Join(s.root, "etc", "secruna", sub)
			mustMkdir(t, dir)
			if err := os.Chmod(dir, 0o777); err != nil { // The unsafe mode is the fixture.
				t.Fatal(err)
			}
			plan := s.systemPlan(t)
			_, err := System(context.Background(), sys, opt, []InstallPlan{plan})
			if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "writable by group or others") {
				t.Fatalf("err = %v, want a refusal of the unsafe system directory", err)
			}
			var want []string
			if sub != "" {
				want = []string{"/" + sub}
			}
			if diff := cmp.Diff(want, entries(t, filepath.Join(s.root, "etc", "secruna"))); diff != "" {
				t.Errorf("a refused apply wrote (-want +got):\n%s", diff)
			}
			if _, err := os.Lstat(plan.Files[0].Path); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a refused apply wrote the drop-in: %v", err)
			}
		})
	}
}

// TestResolveHomeWindows: on Windows the base of $SECRUNA_HOME is USERPROFILE (HOME is normally unset there), so an
// elevated system install resolves a home without SECRUNA_HOME; without USERPROFILE it refuses.
func TestResolveHomeWindows(t *testing.T) {
	s := newSysFixture(t)
	env := map[string]string{"USERPROFILE": s.devHome, "USERNAME": "dev"}
	id := Identity{GOOS: "windows", Euid: -1, Elevated: func() bool { return true }, Getenv: func(k string) string { return env[k] }}
	home, err := ResolveHome(id)
	if err != nil || home.Dir != filepath.Join(s.devHome, ".secruna") || home.accountName != "dev" || home.UID != -1 {
		t.Errorf("home = %+v, %v; want %s owned by the caller", home, err, filepath.Join(s.devHome, ".secruna"))
	}
	env = map[string]string{"HOME": s.devHome}
	if _, err := ResolveHome(id); !errors.Is(err, ErrRefused) {
		t.Errorf("a Windows home from HOME alone resolved: %v", err)
	}
}
