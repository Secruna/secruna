// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/model"
)

// trustView is a trust_entry node reduced to its kind fields: each is its
// JSON text, or "unknown:<reason>".
type trustView struct {
	Trust, PathKind, WorkTrees string
}

func showReason(v model.Value) string {
	if v.IsUnknown() {
		return "unknown:" + v.UnknownReason()
	}
	return show(v)
}

func viewTrust(t *testing.T, nodes []model.Node) []trustView {
	t.Helper()
	out := []trustView{}
	for _, n := range nodes {
		if n.Kind != KindTrustEntry || len(n.Fields) != 3 {
			t.Fatalf("node %q with %d fields, want a trust_entry with 3", n.Kind, len(n.Fields))
		}
		f := map[string]string{}
		for _, m := range n.Fields {
			f[m.Key] = showReason(m.Value)
		}
		out = append(out, trustView{Trust: f["trust"], PathKind: f["path_kind"], WorkTrees: f["work_trees_found"]})
	}
	return out
}

const (
	trustHome      = "/home/alice"
	notProbed      = "unknown:scope_not_scanned"
	probeTruncated = "unknown:tree_truncated"
	trustUnparsed  = "unknown:input_unparsed"
)

// fakeProbe answers from a table and records the paths it was asked for.
type fakeProbe struct {
	results map[string]TrustProbe
	asked   []string
}

func (p *fakeProbe) probe(_ context.Context, path string) TrustProbe {
	p.asked = append(p.asked, path)
	return p.results[path]
}

func codexConfig(data string) UnitInput {
	return UnitInput{ID: "user", Kind: "user", Files: []FileInput{{
		Path: "~/.codex/config.toml", Client: "codex", Scope: model.ScopeUser, Format: "toml", Settings: true,
		Data: []byte(data),
	}}}
}

func claudeJSON(data string) UnitInput {
	return UnitInput{ID: "user", Kind: "user", Files: []FileInput{{
		Path: "~/.claude.json", Client: ClientClaudeCode, Scope: model.ScopeUser, Format: "json", Data: []byte(data),
	}}}
}

// TestTrustPathKinds is the path-kind table of scan-engine §3.4 and §4.9
// over Codex [projects."<path>"] entries: root and
// home by the path, the others by the probe; only trusted absolute paths are
// probed, and what was not determined is Unknown.
func TestTrustPathKinds(t *testing.T) {
	t.Parallel()
	const config = `model = "gpt"
[projects."/"]
trust_level = "trusted"
[projects."/home/alice"]
trust_level = "trusted"
[projects."/home/alice/"]
trust_level = "trusted"
[projects."/work/clones"]
trust_level = "trusted"
[projects."/work/acme"]
trust_level = "trusted"
[projects."/work/one-below"]
trust_level = "trusted"
[projects."/work/empty"]
trust_level = "trusted"
[projects."/work/huge"]
trust_level = "trusted"
[projects."/work/untrusted-clones"]
trust_level = "untrusted"
[projects."relative/clones"]
trust_level = "trusted"
[projects."/work/odd"]
trust_level = "maybe"
[projects."/work/missing"]
sandbox = "read-only"
`
	probe := &fakeProbe{results: map[string]TrustProbe{
		"/":               {Unknown: "tree_truncated"},
		"/home/alice":     {WorkTrees: 7},
		"/work/clones":    {WorkTrees: 3},
		"/work/acme":      {WorkTrees: 1, Self: true},
		"/work/one-below": {WorkTrees: 1},
		"/work/empty":     {},
		"/work/huge":      {Unknown: "tree_truncated"},
	}}
	got := ModelTrust(context.Background(), codexConfig(config), TrustEnv{Home: trustHome, Probe: probe.probe})
	want := []trustView{
		{`"trusted"`, `"root"`, probeTruncated},
		{`"trusted"`, `"home"`, "7"},
		{`"trusted"`, `"home"`, "7"},
		{`"trusted"`, `"multi_repo_parent"`, "3"},
		{`"trusted"`, `"single_repo"`, "1"},
		{`"trusted"`, `"other"`, "1"},
		{`"trusted"`, `"other"`, "0"},
		{`"trusted"`, probeTruncated, probeTruncated},
		{`"untrusted"`, notProbed, notProbed},
		{`"trusted"`, trustUnparsed, trustUnparsed},
		{trustUnparsed, notProbed, notProbed},
		{trustUnparsed, notProbed, notProbed},
	}
	if d := cmp.Diff(want, viewTrust(t, got.Nodes)); d != "" {
		t.Errorf("trust entries (-want +got):\n%s", d)
	}
	asked := []string{"/", "/home/alice", "/home/alice", "/work/clones", "/work/acme", "/work/one-below", "/work/empty", "/work/huge"}
	if d := cmp.Diff(asked, probe.asked); d != "" {
		t.Errorf("probed paths (-want +got): only trusted absolute paths are probed\n%s", d)
	}
	if len(got.Diagnostics) != 0 || len(got.Unparsed) != 0 {
		t.Errorf("diagnostics %v, unparsed %v", got.Diagnostics, got.Unparsed)
	}
	for _, n := range got.Nodes {
		if n.Unit != "user" || n.File != "~/.codex/config.toml" || n.Client != "codex" || n.Scope != model.ScopeUser {
			t.Errorf("common fields %+v", n)
		}
		if l := n.Fields[0].Value.Loc(); l.Line == 0 {
			t.Errorf("trust of %v has no source line", n.Fields)
		}
	}
}

// TestTrustClaudeJSON: ~/.claude.json projects.<path>.hasTrustDialogAccepted
// gives accepted or untrusted; an entry without the key gives no node, and
// nothing else of the file reaches the model (§2.9).
func TestTrustClaudeJSON(t *testing.T) {
	t.Parallel()
	const data = `{
  "userID": "not-kept",
  "projects": {
    "/work/clones": {"hasTrustDialogAccepted": true, "history": ["not-kept"]},
    "/work/acme": {"hasTrustDialogAccepted": false},
    "/work/unasked": {"allowedTools": []},
    "/home/alice": {"hasTrustDialogAccepted": true},
    "/work/odd": {"hasTrustDialogAccepted": "yes"}
  }
}`
	probe := &fakeProbe{results: map[string]TrustProbe{"/work/clones": {WorkTrees: 3}, "/home/alice": {WorkTrees: 2}}}
	got := ModelTrust(context.Background(), claudeJSON(data), TrustEnv{Home: trustHome, Probe: probe.probe})
	want := []trustView{
		{`"accepted"`, `"multi_repo_parent"`, "3"},
		{`"untrusted"`, notProbed, notProbed},
		{`"accepted"`, `"home"`, "2"},
		{trustUnparsed, notProbed, notProbed},
	}
	if d := cmp.Diff(want, viewTrust(t, got.Nodes)); d != "" {
		t.Errorf("trust entries (-want +got):\n%s", d)
	}
	if d := cmp.Diff([]string{"/work/clones", "/home/alice"}, probe.asked); d != "" {
		t.Errorf("probed paths (-want +got):\n%s", d)
	}
	for _, n := range got.Nodes {
		if !n.PrivacyRestricted || n.Client != ClientClaudeCode || n.File != "~/.claude.json" {
			t.Errorf("common fields %+v", n)
		}
	}
}

// TestTrustProbedOnDisk runs the producer with the probe of
// internal/scan/discover over real directories: a directory holding three
// clones is multi_repo_parent with work_trees_found 3 (criterion 1), and the
// same configuration in a --scope repo run is probed not at all (criterion 4).
func TestTrustProbedOnDisk(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	for _, clone := range []string{"a", "b", "c"} {
		if err := os.MkdirAll(filepath.Join(parent, clone, ".git"), 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
	}
	single := filepath.Join(parent, "a")
	config := "[projects." + q(parent) + "]\ntrust_level = \"trusted\"\n[projects." + q(single) + "]\ntrust_level = \"trusted\"\n"
	probeAt := func(scope discover.Scope) func(context.Context, string) TrustProbe {
		return func(ctx context.Context, p string) TrustProbe {
			return TrustProbe(discover.ProbeTrustPath(ctx, scope, p))
		}
	}
	got := ModelTrust(context.Background(), codexConfig(config), TrustEnv{Home: trustHome, Probe: probeAt(discover.ScopeUser)})
	want := []trustView{{`"trusted"`, `"multi_repo_parent"`, "3"}, {`"trusted"`, `"single_repo"`, "1"}}
	if d := cmp.Diff(want, viewTrust(t, got.Nodes)); d != "" {
		t.Errorf("scope user (-want +got):\n%s", d)
	}
	// A trusted path that is itself a work tree must still count its clones.
	if err := os.Mkdir(filepath.Join(parent, ".git"), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	got = ModelTrust(context.Background(), codexConfig(config), TrustEnv{Home: trustHome, Probe: probeAt(discover.ScopeUser)})
	want = []trustView{{`"trusted"`, `"multi_repo_parent"`, "4"}, {`"trusted"`, `"single_repo"`, "1"}}
	if d := cmp.Diff(want, viewTrust(t, got.Nodes)); d != "" {
		t.Errorf("work tree containing clones (-want +got):\n%s", d)
	}
	got = ModelTrust(context.Background(), codexConfig(config), TrustEnv{Home: trustHome, Probe: probeAt(discover.ScopeRepo)})
	want = []trustView{{`"trusted"`, notProbed, notProbed}, {`"trusted"`, notProbed, notProbed}}
	if d := cmp.Diff(want, viewTrust(t, got.Nodes)); d != "" {
		t.Errorf("scope repo (-want +got):\n%s", d)
	}
}

// TestTrustSelfWithClones checks classification independently of discovery.
func TestTrustSelfWithClones(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		path, kind string
	}{
		{"/", "root"},
		{trustHome, "home"},
		{"/work/clones", "multi_repo_parent"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			probe := &fakeProbe{results: map[string]TrustProbe{tc.path: {Self: true, WorkTrees: 31}}}
			config := "[projects." + q(tc.path) + "]\ntrust_level = \"trusted\"\n"
			got := ModelTrust(context.Background(), codexConfig(config), TrustEnv{Home: trustHome, Probe: probe.probe})
			want := []trustView{{`"trusted"`, q(tc.kind), "31"}}
			if d := cmp.Diff(want, viewTrust(t, got.Nodes)); d != "" {
				t.Errorf("work tree containing clones (-want +got):\n%s", d)
			}
		})
	}
}

// TestTrustWithoutProbe: without a probe (a run without user scope) the
// count is Unknown, never 0, and only what the path itself says is known.
func TestTrustWithoutProbe(t *testing.T) {
	t.Parallel()
	const config = "[projects.\"/\"]\ntrust_level = \"trusted\"\n[projects.\"/home/alice\"]\ntrust_level = \"trusted\"\n" +
		"[projects.\"/work/clones\"]\ntrust_level = \"trusted\"\n"
	got := ModelTrust(context.Background(), codexConfig(config), TrustEnv{Home: trustHome})
	want := []trustView{
		{`"trusted"`, `"root"`, notProbed},
		{`"trusted"`, `"home"`, notProbed},
		{`"trusted"`, notProbed, notProbed},
	}
	if d := cmp.Diff(want, viewTrust(t, got.Nodes)); d != "" {
		t.Errorf("trust entries (-want +got):\n%s", d)
	}
	// A repository file is never probed, whatever paths it states.
	probe := &fakeProbe{results: map[string]TrustProbe{"/work/clones": {WorkTrees: 3}}}
	repo := codexConfig(config)
	repo.ID, repo.Kind = "local/acme", "repository"
	repo.Files[0].Path, repo.Files[0].Scope = ".codex/config.toml", model.ScopeProject
	got = ModelTrust(context.Background(), repo, TrustEnv{Home: trustHome, Probe: probe.probe})
	if d := cmp.Diff(want, viewTrust(t, got.Nodes)); d != "" || len(probe.asked) != 0 {
		t.Errorf("repository unit: probed %v (-want +got):\n%s", probe.asked, d)
	}
	// Without a known home directory no path is "home", and none is "other".
	got = ModelTrust(context.Background(), codexConfig(config), TrustEnv{})
	if v := viewTrust(t, got.Nodes); len(v) != 3 || v[1].PathKind != notProbed {
		t.Errorf("without a home directory: %v, want three entries, the second with path_kind Unknown", v)
	}
}

// TestTrustUnparsed: a file that does not parse, or whose projects key is not
// a table, yields no node, a diagnostic and an Unparsed record naming
// trust_entry, so that SCN-304 is not assessed instead of clean. Files of
// other clients and files without projects yield nothing.
func TestTrustUnparsed(t *testing.T) {
	t.Parallel()
	for name, u := range map[string]UnitInput{
		"broken toml":            codexConfig("[projects.\"/work\"\ntrust_level ="),
		"projects not a table":   codexConfig("projects = \"/work/clones\"\n"),
		"broken json":            claudeJSON(`{"projects": {"/work/clones": {"hasTrustDialogAccepted": tru`),
		"projects not an object": claudeJSON(`{"projects": ["/work/clones"]}`),
	} {
		got := ModelTrust(context.Background(), u, TrustEnv{Home: trustHome})
		wantUnparsed := []Unparsed{{Unit: "user", Path: u.Files[0].Path, Kinds: []string{KindTrustEntry}}}
		if len(got.Nodes) != 0 || len(got.Diagnostics) == 0 || !cmp.Equal(wantUnparsed, got.Unparsed) {
			t.Errorf("%s: nodes %v, diagnostics %v, unparsed %v", name, got.Nodes, got.Diagnostics, got.Unparsed)
		}
	}
	other := codexConfig("[projects.\"/work/clones\"]\ntrust_level = \"trusted\"\n")
	other.Files[0].Client = "cursor"
	for name, u := range map[string]UnitInput{
		"no projects table": codexConfig("model = \"gpt\"\n"),
		"no projects key":   claudeJSON(`{"mcpServers": {}}`),
		"another client":    other,
	} {
		got := ModelTrust(context.Background(), u, TrustEnv{Home: trustHome})
		if len(got.Nodes) != 0 || len(got.Diagnostics) != 0 || len(got.Unparsed) != 0 {
			t.Errorf("%s: %+v, want nothing", name, got)
		}
	}
}
