// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
	"github.com/secruna/secruna/policies"
)

// fixedNow is the injected clock of every test apply.
func fixedNow() time.Time { return time.Date(2026, 11, 22, 14, 30, 58, 120_000_000, time.UTC) }

// stateHome is the --home written into the registrations: a fixed path, so
// that the golden hashes do not depend on the temporary directory.
const stateHome = "/home/alice/.secruna"

// fixture is a test home: a user home with ~/.claude/settings.json and a
// $SECRUNA_HOME, all below one temporary directory.
type fixture struct {
	dir, home, cfg, settings string
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	dir := t.TempDir()
	f := fixture{dir: dir, home: filepath.Join(dir, "user", ".secruna"), cfg: filepath.Join(dir, "user", ".claude")}
	f.settings = filepath.Join(f.cfg, "settings.json")
	if err := os.MkdirAll(f.cfg, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.settings, readTestdata(t, "apply/settings.before.json"), 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// claudePlan compiles the baseline template for the fixture's Claude Code user scope.
func (f fixture) claudePlan(t *testing.T, mode policy.Mode, version string) InstallPlan {
	t.Helper()
	data, err := policies.Files.ReadFile("baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Parse(data, policy.Options{File: "baseline", Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	doc.Mode = mode
	c, err := policy.Compile(policy.Merge([]policy.Source{{Doc: doc}}, policy.MergeOptions{}), policy.CompileOptions{
		Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Downgrades: policy.BuiltinDowngrades, Digests: map[string]string{"baseline": policy.Digest(data)},
	})
	if err != nil {
		t.Fatal(err)
	}
	o := compile.ClaudeOptions{
		OS: runtime.GOOS, Scope: "user", UserHome: filepath.Dir(f.cfg), ConfigDir: f.cfg,
		StateHome: stateHome, BinaryPath: "/opt/homebrew/bin/secruna",
	}
	if err := json.Unmarshal(readTestdata(t, "apply/scopes.json"), &o.BuiltinScopes); err != nil {
		t.Fatal(err)
	}
	p, err := compile.ClaudeCode(c, o)
	if err != nil {
		t.Fatal(err)
	}
	return FromClaude(p, c, "user", "", version, f.cfg)
}

func (f fixture) options() Options {
	n := 0
	return Options{
		Home: f.home, StateHome: stateHome, Version: "0.1.0",
		Binary: Binary{
			Path: "/opt/homebrew/bin/secruna", ResolvedPath: "/opt/homebrew/Cellar/secruna/0.1.0/bin/secruna",
			SHA256: "sha256:a606580812efbe96528d810616982640361d44ab6750c83f636b43c66a715c24", InstallChannel: "homebrew",
		},
		Now: fixedNow,
		NewID: func() string {
			n++
			return fmt.Sprintf("ins_01m81tnknme00r00%010d", n)
		},
		Redact: secrets.Redact,
	}
}

func (f fixture) manifestPath() string { return filepath.Join(f.home, "state", "applied.json") }

// TestApplyACLFailureLeavesNoState checks the ACL failure ordering on every OS.
func TestApplyACLFailureLeavesNoState(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(fmt.Sprintf("existing-home=%t", existing), func(t *testing.T) {
			f := newFixture(t)
			if existing {
				if err := os.Mkdir(f.home, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			before := entries(t, f.dir)
			original := readFile(t, f.settings)
			opt := f.options()
			fault := errors.New("injected ACL failure")
			opt.restrict = func(dir string) error {
				if dir != f.home {
					t.Errorf("restrict(%q), want %q", dir, f.home)
				}
				if info, err := os.Stat(dir); err != nil || !info.IsDir() {
					t.Fatalf("home must exist before restriction: %v", err)
				}
				if _, err := os.Stat(filepath.Join(dir, "state")); !errors.Is(err, fs.ErrNotExist) {
					t.Error("state created before the home was restricted")
				}
				return fault
			}
			plan := InstallPlan{Client: "claude-code", Scope: "user", Mode: "enforce", ClientVersion: claudeFloor(t)}
			_, err := Apply(t.Context(), opt, []InstallPlan{plan})
			if !errors.Is(err, ErrRefused) || !errors.Is(err, fault) {
				t.Fatalf("err = %v; want ACL refusal", err)
			}
			if diff := cmp.Diff(before, entries(t, f.dir)); diff != "" {
				t.Errorf("ACL refusal changed entries (-before +after):\n%s", diff)
			}
			if !bytes.Equal(original, readFile(t, f.settings)) {
				t.Error("ACL refusal changed the client file")
			}
		})
	}
}

// claudeFloor is the lowest Claude Code version that enforce accepts without --allow-fail-open.
func claudeFloor(t *testing.T) string {
	t.Helper()
	i := slices.IndexFunc(compile.Minimums(), func(m compile.Minimum) bool { return m.Target == compile.TargetClaudeCode })
	if i < 0 || compile.Minimums()[i].Enforce == "" {
		t.Fatal("no fail-closed floor for Claude Code")
	}
	return compile.Minimums()[i].Enforce
}

// A system install cannot suppress the user's ACL by sharing its transaction.
func TestApplyRefusesMixedSystemScope(t *testing.T) {
	f := newFixture(t)
	userPlan := InstallPlan{
		Client: "claude-code", Scope: "user", Mode: "enforce", ClientVersion: claudeFloor(t),
		Files: []FilePlan{{
			Path: f.settings, Root: f.cfg, Format: "json", Strategy: "merge_json",
			Elements: []Element{{Path: []string{"requiredMinimumVersion"}, Value: json.RawMessage(`"2.1.295"`)}},
		}},
	}
	systemPlan := userPlan
	systemPlan.Scope = "system"
	before := fileState(t, f.dir)
	for _, plans := range [][]InstallPlan{{userPlan, systemPlan}, {systemPlan, userPlan}} {
		_, err := Apply(t.Context(), f.options(), plans)
		if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "mixed system and user scopes") {
			t.Errorf("mixed scopes: %v; want refusal before writing", err)
		}
		if diff := cmp.Diff(before, fileState(t, f.dir)); diff != "" {
			t.Errorf("mixed scopes wrote files (-before +after):\n%s", diff)
		}
	}
}

// fileState is the content hash and mtime of every regular file under a directory.
func fileState(t *testing.T, root string) map[string]string {
	t.Helper()
	m := map[string]string{}
	r, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.IsDir() {
			m[p] = "dir"
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		b, err := r.ReadFile(rel)
		if err != nil {
			return err
		}
		m[p] = fmt.Sprintf("%x %d %o", sha256.Sum256(b), info.ModTime().UnixNano(), info.Mode())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TestDryRunWritesNothing: acceptance 1, §22 row "Dry run writes nothing".
func TestDryRunWritesNothing(t *testing.T) {
	f := newFixture(t)
	before := fileState(t, f.dir)
	opt := f.options()
	opt.DryRun = true
	opt.Confirm = func(string) bool { t.Fatal("dry run asked for confirmation"); return false }
	res, err := Apply(context.Background(), opt, []InstallPlan{f.claudePlan(t, policy.ModeEnforce, "2.1.327")})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if diff := cmp.Diff(before, fileState(t, f.dir)); diff != "" {
		t.Fatalf("dry run changed files (-before +after):\n%s", diff)
	}
	for _, want := range []string{"--- " + f.settings, "+++ " + f.settings, "@@ -", "\n+    \"PreToolUse\": [\n", "\n       \"Bash(npm run test *)\"\n", "compilation", "Nothing written (dry run)"} {
		if !strings.Contains(res.Output, want) {
			t.Errorf("dry-run output lacks %q:\n%s", want, res.Output)
		}
	}
	if res.Manifest != nil || res.Changed != 0 {
		t.Errorf("dry run result = %d changed, manifest %q", res.Changed, res.Manifest)
	}
}

// TestDryRunRedactsContext: context lines go through the display redactor (R7).
func TestDryRunRedactsContext(t *testing.T) {
	f := newFixture(t)
	if err := os.WriteFile(f.settings, []byte("{\n  \"env\": {\"TOKEN\": \"secret-value-1\"}\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	opt := f.options()
	opt.DryRun = true
	opt.Redact = func(s string) string { return strings.ReplaceAll(s, "secret-value-1", "[redacted]") }
	res, err := Apply(context.Background(), opt, []InstallPlan{f.claudePlan(t, policy.ModeObserve, "2.1.327")})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if strings.Contains(res.Output, "secret-value-1") || !strings.Contains(res.Output, "[redacted]") {
		t.Fatalf("context line not redacted:\n%s", res.Output)
	}
}

// TestRefusals: §11.1 step 4. Each refusal exits without writing anything.
func TestRefusals(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mode      policy.Mode
		version   string
		failOpen  bool
		content   string
		wantError bool
		upgrade   bool
	}{
		{name: "enforce below floor", mode: policy.ModeEnforce, version: "2.1.290", wantError: true},
		{name: "enforce unknown version", mode: policy.ModeEnforce, version: "", wantError: true},
		{name: "enforce unparsable version", mode: policy.ModeEnforce, version: "2.1.x", wantError: true},
		{name: "enforce below floor allowed", mode: policy.ModeEnforce, version: "2.1.290", failOpen: true},
		{name: "enforce at floor", mode: policy.ModeEnforce, version: "2.1.295"},
		// The parts compare as numbers: 2.1.30 and 2.1.3 are below 2.1.295, 2.1.1000 is above it.
		{name: "enforce 2.1.30 below floor", mode: policy.ModeEnforce, version: "2.1.30", wantError: true},
		{name: "enforce 2.1.3 below floor", mode: policy.ModeEnforce, version: "2.1.3", wantError: true},
		{name: "enforce 2.1.1000 above floor", mode: policy.ModeEnforce, version: "2.1.1000"},
		{name: "observe below floor", mode: policy.ModeObserve, version: "2.1.290"},
		// Below the minimum to install of policy-language B.9 (2.1.274) every mode refuses, --allow-fail-open or not.
		{name: "observe below install minimum", mode: policy.ModeObserve, version: "2.1.270", wantError: true, upgrade: true},
		{name: "observe below install minimum fail open", mode: policy.ModeObserve, version: "2.1.270", failOpen: true, wantError: true, upgrade: true},
		{name: "enforce below install minimum fail open", mode: policy.ModeEnforce, version: "2.1.270", failOpen: true, wantError: true, upgrade: true},
		{name: "observe unknown version", mode: policy.ModeObserve, version: "", wantError: true},
		{name: "unparsable target", mode: policy.ModeObserve, version: "2.1.327", content: "{\"hooks\": ", wantError: true},
		{name: "duplicate member", mode: policy.ModeObserve, version: "2.1.327", content: "{\"a\": 1, \"a\": 2}", wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			if tc.content != "" {
				if err := os.WriteFile(f.settings, []byte(tc.content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			before := fileState(t, f.dir)
			opt := f.options()
			opt.AllowFailOpen = tc.failOpen
			_, err := Apply(context.Background(), opt, []InstallPlan{f.claudePlan(t, tc.mode, tc.version)})
			if !tc.wantError {
				if err != nil {
					t.Fatalf("Apply: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("Apply error = %v, want ErrRefused", err)
			}
			if tc.upgrade && !strings.Contains(err.Error(), "upgrade Claude Code to 2.1.274 or later") {
				t.Errorf("Apply error = %v, want the upgrade instruction", err)
			}
			after := fileState(t, f.dir)
			delete(after, filepath.Join(f.home, "state", "apply.lock"))
			for p := range after {
				if _, ok := before[p]; !ok && after[p] == "dir" {
					delete(after, p) // the state directory of the lock
				}
			}
			if diff := cmp.Diff(before, after); diff != "" {
				t.Fatalf("refusal wrote (-before +after):\n%s", diff)
			}
		})
	}
}

// TestDryRunUnknownVersion: a dry run writes nothing, so a Claude Code of unknown version (not installed) does not
// stop the preview, which says that the apply itself refuses; enforce without --allow-fail-open still refuses
// (SEC-23). The apply itself refuses an unknown version in every mode (TestRefusals).
func TestDryRunUnknownVersion(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mode     policy.Mode
		failOpen bool
		refused  bool
	}{
		{name: "observe", mode: policy.ModeObserve},
		{name: "enforce fail open", mode: policy.ModeEnforce, failOpen: true},
		{name: "enforce", mode: policy.ModeEnforce, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			before := fileState(t, f.dir)
			opt := f.options()
			opt.DryRun, opt.AllowFailOpen = true, tc.failOpen
			res, err := Apply(context.Background(), opt, []InstallPlan{f.claudePlan(t, tc.mode, "")})
			if tc.refused {
				if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "Claude Code of unknown version cannot fail closed") {
					t.Fatalf("Apply error = %v, want the fail-closed refusal naming Claude Code", err)
				}
			} else if err != nil {
				t.Fatalf("Apply: %v", err)
			} else if !strings.Contains(res.Output, "note: Claude Code version unknown; secruna guard apply refuses it until Claude Code 2.1.274 or later") {
				t.Errorf("dry run lacks the unknown-version note:\n%s", res.Output)
			}
			if diff := cmp.Diff(before, fileState(t, f.dir)); diff != "" {
				t.Fatalf("dry run wrote (-before +after):\n%s", diff)
			}
		})
	}
}

// TestNotConfirmedWritesNothing: §11.1 step 6.
func TestNotConfirmedWritesNothing(t *testing.T) {
	f := newFixture(t)
	original := readFile(t, f.settings)
	opt := f.options()
	var summary string
	opt.Confirm = func(s string) bool { summary = s; return false }
	if _, err := Apply(context.Background(), opt, []InstallPlan{f.claudePlan(t, policy.ModeObserve, "2.1.327")}); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("Apply error = %v, want ErrNotConfirmed", err)
	}
	if !strings.Contains(summary, f.settings) {
		t.Errorf("summary %q does not name the file", summary)
	}
	if !bytes.Equal(original, readFile(t, f.settings)) {
		t.Fatal("unconfirmed apply changed the file")
	}
	if _, err := os.Stat(f.manifestPath()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("manifest written: %v", err)
	}
}

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestApplyPlanBackupAndLog: the written file is the merge of the plan, the
// backup is byte-exact, and guard.applied is logged once with the manifest hash.
func TestApplyPlanBackupAndLog(t *testing.T) {
	f := newFixture(t)
	original := readFile(t, f.settings)
	plan := f.claudePlan(t, policy.ModeEnforce, "2.1.327")
	opt := f.options()
	var logged []event.Applied
	opt.Log = func(_ context.Context, a event.Applied) error { logged = append(logged, a); return nil }
	res, err := Apply(context.Background(), opt, []InstallPlan{plan})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	want, err := MergeJSON(context.Background(), f.settings, original, plan.Files[0].Elements, nil)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(want.Data), string(readFile(t, f.settings))); diff != "" {
		t.Fatalf("written file (-want +got):\n%s", diff)
	}
	var m Manifest
	if err := json.Unmarshal(readFile(t, f.manifestPath()), &m); err != nil {
		t.Fatal(err)
	}
	file := m.Installs[0].Files[0]
	if !bytes.Equal(readFile(t, file.BackupPath), original) {
		t.Fatal("backup is not byte-exact")
	}
	if info, err := os.Stat(file.BackupPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode: %v %v", info, err)
	}
	if res.Changed != 1 || !bytes.Equal(res.Manifest, readFile(t, f.manifestPath())) {
		t.Fatalf("result: %d changed", res.Changed)
	}
	sum := sha256.Sum256(res.Manifest)
	wantLog := []event.Applied{{
		Clients: []string{"claude-code"}, Scope: "user", ManifestSHA256: fmt.Sprintf("sha256:%x", sum),
		FilesChanged: 1, PolicyHash: plan.PolicyHash,
	}}
	if diff := cmp.Diff(wantLog, logged); diff != "" {
		t.Fatalf("guard.applied (-want +got):\n%s", diff)
	}
}

// TestApplyTwiceIsIdempotent: acceptance 3. The second apply runs at a later time, writes no client file and no
// backup, and changes only the revision and the two times of that run (updated_at, checked_at): applied_at stays
// the time of the apply that wrote the files.
func TestApplyTwiceIsIdempotent(t *testing.T) {
	f := newFixture(t)
	plan := f.claudePlan(t, policy.ModeEnforce, "2.1.327")
	if _, err := Apply(context.Background(), f.options(), []InstallPlan{plan}); err != nil {
		t.Fatalf("first Apply: %v", err)
	}
	first := readFile(t, f.manifestPath())
	before := fileState(t, f.dir)
	later := f.options()
	later.Now = func() time.Time { return fixedNow().Add(36 * time.Hour) }
	res, err := Apply(context.Background(), later, []InstallPlan{plan})
	if err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	if res.Changed != 0 {
		t.Errorf("second apply changed %d files", res.Changed)
	}
	after := fileState(t, f.dir)
	delete(before, f.manifestPath())
	delete(after, f.manifestPath())
	if diff := cmp.Diff(before, after); diff != "" {
		t.Fatalf("second apply wrote (-first +second):\n%s", diff)
	}
	var want, got Manifest
	if err := json.Unmarshal(first, &want); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(readFile(t, f.manifestPath()), &got); err != nil {
		t.Fatal(err)
	}
	const firstTime, secondTime = "2026-11-22T14:30:58.120Z", "2026-11-24T02:30:58.120Z"
	if want.Revision != 1 || want.Installs[0].AppliedAt != firstTime {
		t.Fatalf("first manifest: revision %d applied at %s, want 1 at %s", want.Revision, want.Installs[0].AppliedAt, firstTime)
	}
	want.Revision, want.UpdatedAt, want.Installs[0].Verification.CheckedAt = 2, secondTime, secondTime
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("second manifest (-want +got):\n%s", diff)
	}
}

// exampleInstallID is the install id of the design example's claude-code install.
const exampleInstallID = "ins_01m81tnknme00r000002f3eydh"

// TestManifestGolden validates the persisted manifest against the published
// schema and the complete local golden. Only the shared values are compared
// with the example; compareWithExample documents the excluded fields.
func TestManifestGolden(t *testing.T) {
	f := newFixture(t)
	// The golden records 0644; file creation alone applies the runner's umask.
	if err := os.Chmod(f.settings, 0o644); err != nil {
		t.Fatal(err)
	}
	o := f.options()
	o.NewID = func() string { return exampleInstallID }
	plan := f.claudePlan(t, policy.ModeEnforce, "2.1.327")
	var res Result
	for range 3 {
		var err error
		if res, err = Apply(context.Background(), o, []InstallPlan{plan}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
	}
	if !bytes.Equal(res.Manifest, readFile(t, f.manifestPath())) {
		t.Fatal("persisted manifest differs from the returned manifest")
	}
	if err := schema.Validate("applied-v1", res.Manifest); err != nil {
		t.Fatalf("manifest does not validate against schemas/applied-v1.schema.json: %v", err)
	}
	got := normalizeManifest(t, res.Manifest, f.dir)
	golden := filepath.Join("testdata", "applied.json")
	if flag.Lookup("update-applied").Value.String() == "true" {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if diff := cmp.Diff(string(readFile(t, golden)), string(got)); diff != "" {
		t.Fatalf("manifest (-golden +got):\n%s", diff)
	}
	compareWithExample(t, readFile(t, filepath.FromSlash(examplePath)), res.Manifest, f)
}

// examplePath is the design example of the manifest.
const examplePath = "../../../docs/examples/guard/applied.json"

// TestManifestDiffersFromExample checks that changing shared values fails
// comparison even when all member names and types remain unchanged.
func TestManifestDiffersFromExample(t *testing.T) {
	f := newFixture(t)
	o := f.options()
	o.NewID = func() string { return exampleInstallID }
	plan := f.claudePlan(t, policy.ModeEnforce, "2.1.327")
	var res Result
	for range 3 {
		var err error
		if res, err = Apply(context.Background(), o, []InstallPlan{plan}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
	}
	example := readFile(t, filepath.FromSlash(examplePath))
	compareWithExample(t, example, res.Manifest, f)
	for _, tc := range []struct {
		name   string
		mutate func(*Manifest)
	}{
		{"revision", func(m *Manifest) { m.Revision = 1 }},
		{"mode", func(m *Manifest) { m.Installs[0].Mode = "observe" }},
		{"fail_closed", func(m *Manifest) { m.Installs[0].FailClosed = false }},
		{"rule_id", func(m *Manifest) { m.Installs[0].Native[0].RuleID = "builtin/guard-commands" }},
		{"mapping", func(m *Manifest) { m.Installs[0].Native[0].Mapping = "permissions.deny" }},
		{"pointer", func(m *Manifest) { m.Installs[0].Native[0].Pointer = "/permissions/allow" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m Manifest
			if err := json.Unmarshal(res.Manifest, &m); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&m)
			data, err := m.encode()
			if err != nil {
				t.Fatal(err)
			}
			rec := &recorder{}
			compareWithExample(rec, example, data, f)
			if !rec.failed {
				t.Fatal("changed value compared equal to the example")
			}
		})
	}
}

func TestFromClaudeNativeMappings(t *testing.T) {
	f := newFixture(t)
	for _, mode := range []policy.Mode{policy.ModeEnforce, policy.ModeObserve} {
		t.Run(string(mode), func(t *testing.T) {
			var want []Native
			if mode == policy.ModeEnforce {
				want = []Native{
					{Mapping: "protected-path-deny", RuleID: "builtin/secrets-read", File: f.settings, Pointer: "/permissions/deny"},
					{Mapping: "shell-prefix-deny", RuleID: "builtin/guard-commands", File: f.settings, Pointer: "/permissions/deny"},
				}
			}
			if diff := cmp.Diff(want, f.claudePlan(t, mode, "2.1.327").Native); diff != "" {
				t.Fatalf("native mappings (-want +got):\n%s", diff)
			}
		})
	}
}

// reporter is the part of testing.T that compareWithExample uses.
type reporter interface {
	Helper()
	Errorf(format string, args ...any)
}

// recorder is a reporter that only records a failure.
type recorder struct{ failed bool }

func (*recorder) Helper()                 {}
func (r *recorder) Errorf(string, ...any) { r.failed = true }

// compareWithExample compares shared values with the claude-code install of
// the design example. This is a partial comparison, not full equality.
// The example shows every path as "~"; the
// manifest's paths are checked against the fixture and then shown the same
// way. The example's policy, settings.json bytes and hook command lines are
// illustrative (the design publishes no input that hashes to them), and its
// verification records a successful doctor round trip, while Apply records
// not_verifiable: policy_hash, verification, the file sizes, hashes
// and mtime are compared by presence only. Every owned entry of the example
// must be in the manifest with the same pointer and kind, the native deny
// entries also with the same value hash and prior; every native record of the
// example must be in the manifest.
func compareWithExample(t reporter, example, manifest []byte, f fixture) {
	t.Helper()
	var want, got map[string]any
	if json.Unmarshal(example, &want) != nil || json.Unmarshal(manifest, &got) != nil {
		t.Errorf("unreadable manifest or example")
		return
	}
	want["installs"] = slices.DeleteFunc(want["installs"].([]any), func(in any) bool { return in.(map[string]any)["client"] != "claude-code" })
	expectPath(t, got, "state_home", stateHome)
	installs, _ := got["installs"].([]any)
	if len(installs) != 1 {
		t.Errorf("%d installs, want 1", len(installs))
		return
	}
	in, wantIn := installs[0].(map[string]any), want["installs"].([]any)[0].(map[string]any)
	presentIn(t, wantIn, in, "policy_hash", "verification")
	files, _ := in["files"].([]any)
	if len(files) != 1 {
		t.Errorf("%d files, want 1", len(files))
		return
	}
	file, wantFile := files[0].(map[string]any), wantIn["files"].([]any)[0].(map[string]any)
	backups := filepath.Join(f.home, "state", "backups", exampleInstallID) + string(filepath.Separator)
	if backup, _ := file["backup_path"].(string); !strings.HasPrefix(backup, backups) {
		t.Errorf("backup_path %q is not below %s", backup, backups)
	}
	file["backup_path"] = "~"
	expectPath(t, file, "path", f.settings)
	presentIn(t, wantFile, file, "original_sha256", "original_size", "written_sha256", "written_size", "written_mtime_ns")
	gotOwned, _ := file["owned"].([]any)
	for _, w := range wantFile["owned"].([]any) {
		w := w.(map[string]any)
		if !slices.ContainsFunc(gotOwned, func(e any) bool {
			g := e.(map[string]any)
			same := g["pointer"] == w["pointer"] && g["kind"] == w["kind"]
			if w["pointer"] == "/permissions/deny" {
				same = same && g["value_sha256"] == w["value_sha256"] && g["prior"] == w["prior"]
			}
			return same
		}) {
			t.Errorf("owned entry of the example missing: %v", w)
		}
	}
	native, _ := in["native"].([]any)
	for _, n := range native {
		expectPath(t, n.(map[string]any), "file", f.settings)
	}
	for _, w := range wantIn["native"].([]any) {
		if !slices.ContainsFunc(native, func(g any) bool { return cmp.Equal(g, w) }) {
			t.Errorf("native record of the example missing: %v", w)
		}
	}
	for _, m := range []map[string]any{file, wantFile} {
		delete(m, "owned")
	}
	for _, m := range []map[string]any{in, wantIn} {
		delete(m, "native")
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("manifest differs from the design example (-example +got):\n%s", diff)
	}
}

// expectPath checks that member k of m holds the path p and replaces it with
// "~", the example's form.
func expectPath(t reporter, m map[string]any, k, p string) {
	t.Helper()
	if m[k] != p {
		t.Errorf("%s = %v, want %s", k, m[k], p)
	}
	m[k] = "~"
}

// presentIn checks that each member is present in both and removes it from both.
func presentIn(t reporter, want, got map[string]any, members ...string) {
	t.Helper()
	for _, k := range members {
		_, inGot := got[k]
		_, inWant := want[k]
		if !inGot || !inWant {
			t.Errorf("member %s: present in manifest %t, in example %t", k, inGot, inWant)
		}
		delete(got, k)
		delete(want, k)
	}
}

// normalizeManifest replaces the temporary directory and the file mtimes,
// which differ per run.
func normalizeManifest(t *testing.T, data []byte, dir string) []byte {
	t.Helper()
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	for i := range m.Installs {
		for j := range m.Installs[i].Files {
			m.Installs[i].Files[j].WrittenMtimeNS = 1795357858120000000
		}
	}
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(bytes.ReplaceAll(out, []byte(dir), []byte("/test")), '\n')
}

// manifestFile is files[0] of installs[0] of the manifest at path.
func manifestFile(t *testing.T, path string) File {
	t.Helper()
	var m Manifest
	if err := json.Unmarshal(readFile(t, path), &m); err != nil || len(m.Installs) != 1 || len(m.Installs[0].Files) != 1 {
		t.Fatalf("manifest: %v", err)
	}
	return m.Installs[0].Files[0]
}

// TestReapplyRefreshesRecord: §11.1 "nothing is written and the manifest entry is refreshed only". After the user
// edits an unrelated key, a re-apply writes nothing, records the current bytes as written and keeps the pre-Guard
// original and backup.
func TestReapplyRefreshesRecord(t *testing.T) {
	f := newFixture(t)
	plan := f.claudePlan(t, policy.ModeEnforce, "2.1.327")
	if _, err := Apply(context.Background(), f.options(), []InstallPlan{plan}); err != nil {
		t.Fatalf("first Apply: %v", err)
	}
	first := manifestFile(t, f.manifestPath())
	edited := bytes.Replace(readFile(t, f.settings), []byte(`"model": "opus"`), []byte(`"model": "sonnet"`), 1)
	if err := os.WriteFile(f.settings, edited, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Apply(context.Background(), f.options(), []InstallPlan{plan})
	if err != nil || res.Changed != 0 {
		t.Fatalf("second Apply: changed %d, %v", res.Changed, err)
	}
	if !bytes.Equal(readFile(t, f.settings), edited) {
		t.Fatal("re-apply rewrote the edited file")
	}
	info, err := os.Stat(f.settings)
	if err != nil {
		t.Fatal(err)
	}
	want := first
	want.WrittenSHA256 = fmt.Sprintf("sha256:%x", sha256.Sum256(edited))
	want.WrittenSize, want.WrittenMtimeNS = int64(len(edited)), info.ModTime().UnixNano()
	if diff := cmp.Diff(want, manifestFile(t, f.manifestPath())); diff != "" {
		t.Fatalf("record not refreshed (-want +got):\n%s", diff)
	}
}

// TestReapplyObserveDropsNativeSettings: observe mode writes no native setting, so a re-apply from enforce to observe
// takes out the native settings of the first apply; the file equals an apply of observe alone.
func TestReapplyObserveDropsNativeSettings(t *testing.T) {
	f := newFixture(t)
	original := readFile(t, f.settings)
	enforce, observe := f.claudePlan(t, policy.ModeEnforce, "2.1.327"), f.claudePlan(t, policy.ModeObserve, "2.1.327")
	if len(observe.Files[0].Elements) >= len(enforce.Files[0].Elements) {
		t.Fatal("the observe plan does not write less than the enforce plan")
	}
	for _, plan := range []InstallPlan{enforce, observe} {
		if _, err := Apply(t.Context(), f.options(), []InstallPlan{plan}); err != nil {
			t.Fatalf("Apply %s: %v", plan.Mode, err)
		}
	}
	want, err := MergeJSON(t.Context(), f.settings, original, observe.Files[0].Elements, nil)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(want.Data), string(readFile(t, f.settings))); diff != "" {
		t.Errorf("enforce then observe differs from observe alone (-want +got):\n%s", diff)
	}
}

// TestReapplyThroughLinkInsideRoot: a settings.json that is a link to a file inside the configuration root is
// written at its target, which the manifest records (§11.1 step 7.1); a second apply finds that record, writes
// nothing and keeps the pre-Guard original and backup.
func TestReapplyThroughLinkInsideRoot(t *testing.T) {
	f := newFixture(t)
	store := filepath.Join(f.cfg, "store", "settings.json")
	if err := os.MkdirAll(filepath.Dir(store), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(f.settings, store); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(store, f.settings); err != nil {
		t.Fatal(err)
	}
	original := readFile(t, store)
	plan := f.claudePlan(t, policy.ModeEnforce, "2.1.327")
	if _, err := Apply(context.Background(), f.options(), []InstallPlan{plan}); err != nil {
		t.Fatalf("first Apply: %v", err)
	}
	first := manifestFile(t, f.manifestPath())
	if first.OriginalSHA256 != fmt.Sprintf("sha256:%x", sha256.Sum256(original)) || first.BackupPath == "" {
		t.Fatalf("first record lacks the original or the backup: %+v", first)
	}
	res, err := Apply(context.Background(), f.options(), []InstallPlan{plan})
	if err != nil || res.Changed != 0 {
		t.Fatalf("second Apply: changed %d, %v", res.Changed, err)
	}
	if diff := cmp.Diff(first, manifestFile(t, f.manifestPath())); diff != "" {
		t.Fatalf("record changed on an idempotent re-apply (-first +second):\n%s", diff)
	}
}
