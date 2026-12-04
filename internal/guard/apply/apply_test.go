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
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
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
		Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: map[string]string{"baseline": policy.Digest(data)},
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
	res, err := Apply(context.Background(), opt, []InstallPlan{f.claudePlan(t, policy.ModeObserve, "")})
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
	}{
		{name: "enforce below floor", mode: policy.ModeEnforce, version: "2.1.290", wantError: true},
		{name: "enforce unknown version", mode: policy.ModeEnforce, version: "", wantError: true},
		{name: "enforce unparsable version", mode: policy.ModeEnforce, version: "2.1.x", wantError: true},
		{name: "enforce below floor allowed", mode: policy.ModeEnforce, version: "2.1.290", failOpen: true},
		{name: "enforce at floor", mode: policy.ModeEnforce, version: "2.1.295"},
		{name: "observe below floor", mode: policy.ModeObserve, version: "2.1.290"},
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

// TestNotConfirmedWritesNothing: §11.1 step 6.
func TestNotConfirmedWritesNothing(t *testing.T) {
	f := newFixture(t)
	original := readFile(t, f.settings)
	opt := f.options()
	var summary string
	opt.Confirm = func(s string) bool { summary = s; return false }
	if _, err := Apply(context.Background(), opt, []InstallPlan{f.claudePlan(t, policy.ModeObserve, "")}); !errors.Is(err, ErrNotConfirmed) {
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

// TestApplyTwiceIsIdempotent: acceptance 3. The second apply writes no client
// file and no backup, and the manifest differs only in its revision.
func TestApplyTwiceIsIdempotent(t *testing.T) {
	f := newFixture(t)
	plan := f.claudePlan(t, policy.ModeEnforce, "2.1.327")
	if _, err := Apply(context.Background(), f.options(), []InstallPlan{plan}); err != nil {
		t.Fatalf("first Apply: %v", err)
	}
	first := readFile(t, f.manifestPath())
	before := fileState(t, f.dir)
	res, err := Apply(context.Background(), f.options(), []InstallPlan{plan})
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
	var a, b map[string]any
	if err := json.Unmarshal(first, &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(readFile(t, f.manifestPath()), &b); err != nil {
		t.Fatal(err)
	}
	if a["revision"] != 1.0 || b["revision"] != 2.0 {
		t.Fatalf("revisions %v then %v, want 1 then 2", a["revision"], b["revision"])
	}
	delete(a, "revision")
	delete(b, "revision")
	if diff := cmp.Diff(a, b); diff != "" {
		t.Fatalf("manifest changed beyond revision (-first +second):\n%s", diff)
	}
}

// TestManifestGolden: acceptance 4. The manifest validates against
// applied-v1.schema.json and equals testdata/applied.json; its members are the
// members of the design example's claude-code install.
func TestManifestGolden(t *testing.T) {
	f := newFixture(t)
	// The golden records 0644; file creation alone applies the runner's umask.
	if err := os.Chmod(f.settings, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Apply(context.Background(), f.options(), []InstallPlan{f.claudePlan(t, policy.ModeEnforce, "2.1.327")})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := validateApplied(t, res.Manifest); err != nil {
		t.Fatalf("manifest does not validate: %v", err)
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
	example, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "examples", "guard", "applied.json"))
	if err != nil {
		t.Fatal(err)
	}
	// native[].rule_id: the compile plan does not name the rule of a native
	// element yet (a known follow-up).
	want := slices.DeleteFunc(memberPaths(t, example, "claude-code"), func(p string) bool { return p == "/installs/native/rule_id" })
	if diff := cmp.Diff(want, memberPaths(t, got, "claude-code")); diff != "" {
		t.Fatalf("members differ from the design example (-example +got):\n%s", diff)
	}
}

// validateApplied validates a manifest against the design copy of
// applied-v1.schema.json (docs/schemas), with no URL loader.
func validateApplied(t *testing.T, doc []byte) error {
	t.Helper()
	src, err := os.Open(filepath.Join("..", "..", "..", "docs", "schemas", "applied-v1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()
	sch, err := jsonschema.UnmarshalJSON(src)
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	if err := c.AddResource("embedded:///applied-v1.schema.json", sch); err != nil {
		t.Fatal(err)
	}
	compiled, err := c.Compile("embedded:///applied-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		return err
	}
	return compiled.Validate(v)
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

// memberPaths lists the member paths of the manifest's top level and of the
// first install of client, with array indices dropped.
func memberPaths(t *testing.T, data []byte, client string) []string {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				seen[prefix+"/"+k] = true
				walk(prefix+"/"+k, e)
			}
		case []any:
			for _, e := range x {
				walk(prefix, e)
			}
		}
	}
	for k, v := range doc {
		if k == "installs" {
			continue
		}
		seen["/"+k] = true
		walk("/"+k, v)
	}
	for _, in := range doc["installs"].([]any) {
		if in.(map[string]any)["client"] == client {
			walk("/installs", in)
			break
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return slices.Compact(out)
}
