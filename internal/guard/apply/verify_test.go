// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/pkg/policy"
)

// Logical paths of the fixture machine; every one is placed below a temporary Root.
const (
	tClaudeDir = "/home/alice/.claude"
	tCursorDir = "/home/alice/.cursor"
	tCodexHome = "/home/alice/.codex"
	tRepo      = "/home/alice/src/app"
	macMDM     = "/Library/Managed Preferences/com.anthropic.claudecode.plist"
	macUserMDM = "/Library/Managed Preferences/alice/com.anthropic.claudecode.plist"
	macFile    = "/Library/Application Support/ClaudeCode/managed-settings.json"
	codexMDM   = "/Library/Managed Preferences/com.openai.codex.plist"
)

// codexGuardTables are the scalars Guard writes into the system requirements.toml.
func codexGuardTables() []compile.TOMLTable {
	return []compile.TOMLTable{{Keys: []compile.TOMLKey{
		{Key: "allowed_approval_policies", Value: `["untrusted", "on-request"]`},
		{Key: "allowed_sandbox_modes", Value: `["read-only", "workspace-write"]`},
	}}}
}

// managedFixture writes files (logical path -> testdata/managed file) below a fresh Root and returns the environment.
func managedFixture(t *testing.T, goos string, files map[string]string, registry string) ManagedEnv {
	t.Helper()
	return managedFixtureAt(t, t.TempDir(), goos, files, registry)
}

func managedFixtureAt(t *testing.T, root, goos string, files map[string]string, registry string) ManagedEnv {
	t.Helper()
	for logical, name := range files {
		p := filepath.Join(root, filepath.FromSlash(logical))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		data, inline := strings.CutPrefix(name, "inline:")
		raw := []byte(data)
		if !inline {
			raw = readTestdata(t, "managed/"+name)
		}
		if err := os.WriteFile(p, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return ManagedEnv{
		OS: goos, Root: root, User: "alice", ClaudeDir: tClaudeDir, CursorDir: tCursorDir, CodexHome: tCodexHome,
		// The fixture plist is already the JSON that plutil -convert json -o - prints; "inline:broken" fails like plutil.
		Plist: func(_ context.Context, path string) ([]byte, error) {
			data, err := os.ReadFile(path)
			if err == nil && string(data) == "broken" {
				return nil, errors.New("plutil: invalid property list")
			}
			return data, err
		},
		Registry: func(context.Context) ([]byte, error) {
			if registry == "" {
				return nil, fs.ErrNotExist
			}
			return readTestdata(t, "managed/"+registry), nil
		},
	}
}

// gapLines are the checks that report a gap, as "<id> <client> <gap>", in report order.
func gapLines(checks []Check) []string {
	out := []string{}
	for _, c := range checks {
		if c.Gap != "" {
			out = append(out, fmt.Sprintf("%s %s %s", c.ID, c.Client, c.Gap))
		}
	}
	return out
}

// TestManagedPrecedence runs V1-V10 of policy-language B.10 on fixtures (plist JSON, registry export,
// requirements layers) and asserts the B.8 gap code of each (B.14 row 11).
func TestManagedPrecedence(t *testing.T) {
	cases := []struct {
		name     string
		goos     string
		files    map[string]string
		registry string
		in       ManagedInput
		want     []string
		note     map[string]string // check id -> substring of its note
	}{
		{
			name: "V1 V2 file tier only: the drop-in is effective",
			goos: "darwin", files: map[string]string{macFile: "inline:{\"permissions\":{}}"},
			in: ManagedInput{Clients: []string{"claude-code"}, Scope: "system"}, want: []string{},
			note: map[string]string{"V1": "file", "V2": "effective"},
		},
		{
			name: "V1 V2 no managed source at all", goos: "linux",
			in: ManagedInput{Clients: []string{"claude-code"}, Scope: "system"}, want: []string{},
			note: map[string]string{"V1": "no managed source"},
		},
		{
			name: "V2 remote cache wins without merge", goos: "darwin",
			files: map[string]string{tClaudeDir + "/remote-settings.json": "claude-remote-settings.json", macFile: "claude-managed-settings.json"},
			in:    ManagedInput{Clients: []string{"claude-code"}, Scope: "system"},
			want:  []string{"V2 claude-code discarded_by_managed_precedence"},
			note:  map[string]string{"V1": "remote"},
		},
		{
			name: "V2 MDM plist without merge", goos: "darwin",
			files: map[string]string{macMDM: "claude-mdm.plist.json"},
			in:    ManagedInput{Clients: []string{"claude-code"}, Scope: "system"},
			want:  []string{"V2 claude-code discarded_by_managed_precedence"},
			note:  map[string]string{"V1": "mdm"},
		},
		{
			name: "V2 per-user MDM plist without merge", goos: "darwin",
			files: map[string]string{macUserMDM: "claude-mdm.plist.json"},
			in:    ManagedInput{Clients: []string{"claude-code"}, Scope: "system"},
			want:  []string{"V2 claude-code discarded_by_managed_precedence"},
		},
		{
			name: "V2 MDM plist with merge", goos: "darwin",
			files: map[string]string{macMDM: "claude-mdm-merge.plist.json"},
			in:    ManagedInput{Clients: []string{"claude-code"}, Scope: "system"}, want: []string{},
		},
		{
			name: "V2 MDM plist that plutil cannot convert fails closed", goos: "darwin",
			files: map[string]string{macMDM: "inline:broken"},
			in:    ManagedInput{Clients: []string{"claude-code"}, Scope: "system"},
			want:  []string{"V2 claude-code discarded_by_managed_precedence"},
		},
		{
			name: "V2 plist outside macOS is not read", goos: "linux",
			files: map[string]string{macMDM: "claude-mdm.plist.json"},
			in:    ManagedInput{Clients: []string{"claude-code"}, Scope: "system"}, want: []string{},
		},
		{
			name: "V2 Windows registry value without merge", goos: "windows", registry: "claude-registry-query.txt",
			in:   ManagedInput{Clients: []string{"claude-code"}, Scope: "system"},
			want: []string{"V2 claude-code discarded_by_managed_precedence"},
			note: map[string]string{"V1": "registry"},
		},
		{
			name: "V2 V3 Windows registry value with merge; managed hooks only blocks a user install", goos: "windows",
			registry: "claude-registry-query-merge.txt",
			in:       ManagedInput{Clients: []string{"claude-code"}, Scope: "user"},
			want:     []string{"V3 claude-code blocked_by_managed_hooks_only"},
		},
		{
			name: "V3 allowManagedHooksOnly in the file tier blocks a user install", goos: "darwin",
			files: map[string]string{macFile: "claude-managed-settings.json"},
			in:    ManagedInput{Clients: []string{"claude-code"}, Scope: "user"},
			want:  []string{"V3 claude-code blocked_by_managed_hooks_only"},
		},
		{
			name: "V3 an unreadable managed source fails closed for a user install", goos: "darwin",
			files: map[string]string{macMDM: "inline:broken"},
			in:    ManagedInput{Clients: []string{"claude-code"}, Scope: "user"},
			want:  []string{"V3 claude-code blocked_by_managed_hooks_only"},
			note:  map[string]string{"V3": "cannot be read"},
		},
		{
			name: "V3 allowManagedHooksOnly does not block a system install", goos: "darwin",
			files: map[string]string{macFile: "claude-managed-settings.json"},
			in:    ManagedInput{Clients: []string{"claude-code"}, Scope: "system"}, want: []string{},
		},
		{
			name: "V4 disableAllHooks in user settings", goos: "linux",
			files: map[string]string{tClaudeDir + "/settings.json": "claude-settings-disable-hooks.json"},
			in:    ManagedInput{Clients: []string{"claude-code"}, Scope: "user"},
			want:  []string{"V4 claude-code hooks_disabled"},
		},
		{
			name: "V4 disableAllHooks in project local settings", goos: "linux",
			files: map[string]string{tRepo + "/.claude/settings.local.json": "claude-settings-disable-hooks.json"},
			in:    ManagedInput{Clients: []string{"claude-code"}, Scope: "project", ProjectRoot: tRepo},
			want:  []string{"V4 claude-code hooks_disabled"},
		},
		{
			name: "V4 unparsable user settings fail closed", goos: "linux",
			files: map[string]string{tClaudeDir + "/settings.json": "inline:{\"disableAllHooks\": "},
			in:    ManagedInput{Clients: []string{"claude-code"}, Scope: "user"},
			want:  []string{"V4 claude-code hooks_disabled"},
		},
		{
			name: "V4 managed hooks are unaffected by disableAllHooks", goos: "linux",
			files: map[string]string{tClaudeDir + "/settings.json": "claude-settings-disable-hooks.json"},
			in:    ManagedInput{Clients: []string{"claude-code"}, Scope: "system"}, want: []string{},
		},
		{
			name: "V5 V6 Cursor is informational", goos: "darwin",
			files: map[string]string{
				"/Library/Application Support/Cursor/hooks.json":   "cursor-enterprise-hooks.json",
				tCursorDir + "/managed/team_acme/hooks/audit.json": "inline:{}",
			},
			in: ManagedInput{Clients: []string{"cursor"}, Scope: "user", ClaudeInstalled: true}, want: []string{},
			note: map[string]string{"V5": "de-duplicates", "V6": "team_acme"},
		},
		{
			name: "V7 V8 MDM requirements override a Guard scalar and set managed hooks only", goos: "darwin",
			files: map[string]string{codexMDM: "codex-mdm.plist.json"},
			in:    ManagedInput{Clients: []string{"codex"}, Scope: "user", CodexTables: codexGuardTables(), CodexObserved: true},
			want:  []string{"V7 codex discarded_by_managed_precedence", "V8 codex blocked_by_managed_hooks_only"},
			note:  map[string]string{"V7": "allowed_sandbox_modes"},
		},
		{
			name: "V7 an MDM layer with the same value overrides nothing", goos: "darwin",
			files: map[string]string{codexMDM: "codex-mdm-same.plist.json"},
			in:    ManagedInput{Clients: []string{"codex"}, Scope: "system", CodexTables: codexGuardTables()}, want: []string{},
		},
		{
			name: "V7 MDM requirements that do not decode fail closed", goos: "darwin",
			files: map[string]string{codexMDM: "codex-mdm-bad.plist.json"},
			in:    ManagedInput{Clients: []string{"codex"}, Scope: "system", CodexTables: codexGuardTables()},
			want:  []string{"V7 codex discarded_by_managed_precedence"},
		},
		{
			name: "V7 legacy managed_config.toml overrides a Guard scalar", goos: "linux",
			files: map[string]string{"/etc/codex/managed_config.toml": "codex-managed_config.toml"},
			in:    ManagedInput{Clients: []string{"codex"}, Scope: "system", CodexTables: codexGuardTables()},
			want:  []string{"V7 codex discarded_by_managed_precedence"},
			note:  map[string]string{"V7": "allowed_approval_policies"},
		},
		{
			name: "V8 a requirements layer that does not decode fails closed for a user install", goos: "darwin",
			files: map[string]string{codexMDM: "codex-mdm-bad.plist.json"},
			in:    ManagedInput{Clients: []string{"codex"}, Scope: "user", CodexObserved: true},
			want:  []string{"V8 codex blocked_by_managed_hooks_only"},
			note:  map[string]string{"V8": "cannot be read"},
		},
		{
			name: "V8 an unparsable system requirements.toml fails closed for a user install", goos: "linux",
			files: map[string]string{"/etc/codex/requirements.toml": "inline:allow_managed_hooks_only = "},
			in:    ManagedInput{Clients: []string{"codex"}, Scope: "user", CodexObserved: true},
			want:  []string{"V8 codex blocked_by_managed_hooks_only"},
		},
		{
			name: "V8 managed hooks only does not block a system install", goos: "darwin",
			files: map[string]string{codexMDM: "codex-mdm.plist.json"},
			in:    ManagedInput{Clients: []string{"codex"}, Scope: "system"}, want: []string{},
		},
		{
			name: "V9 hooks feature off in the user config", goos: "linux",
			files: map[string]string{tCodexHome + "/config.toml": "codex-config-hooks-off.toml"},
			in:    ManagedInput{Clients: []string{"codex"}, Scope: "system"},
			want:  []string{"V9 codex hooks_disabled"},
		},
		{
			name: "V9 unparsable config fails closed", goos: "linux",
			files: map[string]string{"/etc/codex/config.toml": "inline:[features\nhooks = "},
			in:    ManagedInput{Clients: []string{"codex"}, Scope: "system"},
			want:  []string{"V9 codex hooks_disabled"},
		},
		{
			name: "V10 user scope is trust_pending until a Codex decision is observed", goos: "linux",
			in:   ManagedInput{Clients: []string{"codex"}, Scope: "user"},
			want: []string{"V10 codex trust_pending"},
			note: map[string]string{"V10": "/hooks"},
		},
		{
			name: "V10 observed decision clears trust_pending", goos: "linux",
			in: ManagedInput{Clients: []string{"codex"}, Scope: "project", ProjectRoot: tRepo, CodexObserved: true}, want: []string{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := managedFixture(t, tc.goos, tc.files, tc.registry)
			checks := StaticChecks(context.Background(), env, tc.in)
			if diff := cmp.Diff(tc.want, gapLines(checks)); diff != "" {
				t.Errorf("gaps (-want +got):\n%s\nchecks: %+v", diff, checks)
			}
			for id, sub := range tc.note {
				found := false
				for _, c := range checks {
					found = found || c.ID == id && strings.Contains(c.Note, sub)
				}
				if !found {
					t.Errorf("no %s note containing %q in %+v", id, sub, checks)
				}
			}
			for _, c := range checks {
				if strings.Contains(c.Note, env.Root) {
					t.Errorf("%s note names the fixture root instead of the logical path: %q", c.ID, c.Note)
				}
			}
		})
	}
}

// TestStaticChecksDeterministic: the report order does not depend on map order or the order of the inputs.
func TestStaticChecksDeterministic(t *testing.T) {
	env := managedFixture(t, "darwin", map[string]string{
		macMDM: "claude-mdm.plist.json", codexMDM: "codex-mdm.plist.json", tClaudeDir + "/settings.json": "claude-settings-disable-hooks.json",
	}, "")
	in := ManagedInput{Clients: []string{"codex", "cursor", "claude-code"}, Scope: "user", CodexTables: codexGuardTables()}
	first := StaticChecks(context.Background(), env, in)
	in.Clients = []string{"claude-code", "codex", "cursor"}
	for range 5 {
		if diff := cmp.Diff(first, StaticChecks(context.Background(), env, in)); diff != "" {
			t.Fatalf("order changed (-first +now):\n%s", diff)
		}
	}
	want := []string{
		"V4 claude-code hooks_disabled", // V2 judges a system-scope drop-in only
		"V7 codex discarded_by_managed_precedence", "V8 codex blocked_by_managed_hooks_only", "V10 codex trust_pending",
	}
	if diff := cmp.Diff(want, gapLines(first)); diff != "" {
		t.Errorf("gaps (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"blocked_by_managed_hooks_only", "discarded_by_managed_precedence", "hooks_disabled", "trust_pending"}, Gaps(first)); diff != "" {
		t.Errorf("Gaps (-want +got):\n%s", diff)
	}
}

// TestRegistrationsPresent is V11: every Guard registration is in the file the client reads, else "modified".
func TestRegistrationsPresent(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	plan := f.claudePlan(t, policy.ModeEnforce, "2.1.300")
	if _, err := Apply(ctx, f.options(), []InstallPlan{plan}); err != nil {
		t.Fatal(err)
	}
	if got := gapLines(RegistrationChecks(ctx, []InstallPlan{plan})); len(got) != 0 {
		t.Fatalf("freshly applied file reports %v", got)
	}
	data, err := os.ReadFile(f.settings)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(data), `"--home"`, `"--homx"`, 1)
	if tampered == string(data) {
		t.Fatal("fixture has no --home argument to tamper with")
	}
	for name, content := range map[string]*string{"tampered command": &tampered, "file deleted": nil, "unparsable": ptr("{\"hooks\": ")} {
		t.Run(name, func(t *testing.T) {
			if content == nil {
				if err := os.Remove(f.settings); err != nil && !errors.Is(err, fs.ErrNotExist) {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(f.settings, []byte(*content), 0o644); err != nil {
				t.Fatal(err)
			}
			want := []string{"V11 claude-code modified"}
			if diff := cmp.Diff(want, gapLines(RegistrationChecks(ctx, []InstallPlan{plan}))); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
		})
	}
}

// TestRegistrationsPresentPerFormat is V11 on the JSON, TOML and rules files of Cursor and Codex: a fresh apply has
// no gap, and an edited, emptied or deleted file of any format is "modified".
func TestRegistrationsPresentPerFormat(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no installed Codex parser participates in unit tests
	for _, client := range []string{"cursor", "codex", "codex-toml"} {
		t.Run(client, func(t *testing.T) {
			f := newFixture(t)
			plan := clientPlan(t, f, client)
			if _, err := Apply(t.Context(), f.options(), []InstallPlan{plan}); err != nil {
				t.Fatal(err)
			}
			if checks := RegistrationChecks(t.Context(), []InstallPlan{plan}); len(gapLines(checks)) != 0 {
				t.Fatalf("freshly applied files report %+v", checks)
			}
			want := []string{"V11 " + plan.Client + " modified"}
			for _, fp := range plan.Files {
				data := readFile(t, fp.Path)
				edited := bytes.Replace(data, []byte("secruna"), []byte("other"), 1)
				if fp.Strategy == "merge_toml" {
					edited = bytes.Replace(data, []byte(" = "), []byte(" = 0 # "), 1)
				}
				if bytes.Equal(edited, data) {
					t.Fatalf("%s: the edit changes nothing", fp.Path)
				}
				for name, content := range map[string][]byte{"edited": edited, "emptied": {}, "deleted": nil} {
					err := os.Remove(fp.Path)
					if content != nil {
						err = os.WriteFile(fp.Path, content, 0o600)
					}
					if err != nil {
						t.Fatal(err)
					}
					if diff := cmp.Diff(want, gapLines(RegistrationChecks(t.Context(), []InstallPlan{plan}))); diff != "" {
						t.Errorf("%s %s (-want +got):\n%s", filepath.Base(fp.Path), name, diff)
					}
					if err := os.WriteFile(fp.Path, data, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
}

// TestRegistrationsNotAssessed: a plan that names nothing to check never reports its registrations as present.
func TestRegistrationsNotAssessed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, files := range map[string][]FilePlan{
		"no files":         nil,
		"empty rules":      {{Path: path, Format: "starlark", Strategy: "owned_file"}},
		"no TOML tables":   {{Path: path, Format: "toml", Strategy: "merge_toml"}},
		"unknown strategy": {{Path: path, Format: "json", Strategy: "other"}},
	} {
		t.Run(name, func(t *testing.T) {
			got := gapLines(RegistrationChecks(t.Context(), []InstallPlan{{Client: "codex", Files: files}}))
			if diff := cmp.Diff([]string{"V11 codex modified"}, got); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
		})
	}
}

func ptr(s string) *string { return &s }

func TestRegistryFailures(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		reader  bool
		wantGap bool
	}{
		{"absent", fs.ErrNotExist, true, false},
		{"access denied", fs.ErrPermission, true, true},
		{"timeout", context.DeadlineExceeded, true, true},
		{"cancelled", context.Canceled, true, true},
		{"unknown failure", errors.New("registry query failed"), true, true},
		{"missing reader", nil, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := managedFixture(t, "windows", nil, "")
			env.Registry = nil
			if tc.reader {
				env.Registry = func(context.Context) ([]byte, error) { return nil, tc.err }
			}
			checks := StaticChecks(context.Background(), env, ManagedInput{Clients: []string{"claude-code"}, Scope: "system"})
			want := []string{}
			if tc.wantGap {
				want = []string{"V2 claude-code " + GapDiscarded}
			}
			if diff := cmp.Diff(want, gapLines(checks)); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
		})
	}
}

func TestRegistryOutput(t *testing.T) {
	const absent = "ERROR: The system was unable to find the specified registry key or value."
	failure := errors.New("exit status 1")
	for _, tc := range []struct {
		name, stderr    string
		err             error
		cancel, missing bool
	}{
		{"missing key", absent, failure, false, true},
		{"access denied", "ERROR: Access is denied.", failure, false, false},
		{"unknown failure", "", failure, false, false},
		{"cancelled after missing text", absent, failure, true, false},
		{"timeout", absent, context.DeadlineExceeded, false, false},
		{"output limit", strings.Repeat("x", maxFileSize+1), failure, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancel {
				cancel()
			}
			_, err := registryOutput(ctx, nil, []byte(tc.stderr), 1, tc.err)
			if err == nil || errors.Is(err, fs.ErrNotExist) != tc.missing {
				t.Fatalf("missing=%t, err=%v", tc.missing, err)
			}
		})
	}
}
