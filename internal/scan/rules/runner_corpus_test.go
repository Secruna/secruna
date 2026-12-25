// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"io/fs"
	"maps"
	"os"
	"path"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/mcpid"
)

// TestRunnerUnitOrderIndependent checks AC4 against the repository's corpus,
// with the built-in rules, rather than only generated model nodes.
func TestRunnerUnitOrderIndependent(t *testing.T) {
	t.Parallel()
	synctest.Test(t, testRunnerFixtureOrder)
}

func testRunnerFixtureOrder(t *testing.T) {
	t.Helper()
	units := fixtureCorpus(t)
	var ids []string
	for _, u := range units {
		ids = append(ids, u.ID)
	}
	want := []string{
		"clean/tree", "clean/home", "cve-2025-59536/tree", "cve-2025-59536/home",
		"ms-actions-writeup/tree", "ms-actions-writeup/home", "multi-client/tree", "multi-client/home",
		"redaction/tree", "redaction/home",
	}
	if diff := cmp.Diff(want, ids); diff != "" {
		t.Fatalf("fixture corpus units (-want +got):\n%s", diff)
	}
	r, err := rules.NewRunner(nil, rules.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	plans, err := rules.LoadPlans(nil, rules.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	first, err := r.Run(t.Context(), units)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Hits) == 0 || len(first.NotAssessed) == 0 {
		t.Fatal("fixture corpus must exercise both hits and not_assessed")
	}
	reversed := slices.Clone(units)
	slices.Reverse(reversed)
	// Every home unit before every repository unit: a full permutation for
	// any number of fixtures.
	var homesFirst []rules.RunUnit
	for _, odd := range []int{1, 0} {
		for i := odd; i < len(units); i += 2 {
			homesFirst = append(homesFirst, units[i])
		}
	}
	for _, order := range [][]rules.RunUnit{reversed, homesFirst, units} {
		again, err := r.Run(t.Context(), order)
		if err != nil {
			t.Fatal(err)
		}
		// Compare every raw-hit field, including private model.Value state,
		// captures and related locations, without printing scanned content.
		if !reflect.DeepEqual(first, again) {
			t.Fatal("fixture corpus output changed with unit order")
		}
	}
	// Run sorts its units, so an input order alone does not change the order
	// of work. One Run per unit does: each unit is finished before the next.
	for _, order := range [][]rules.RunUnit{units, reversed, homesFirst} {
		if !reflect.DeepEqual(first, runOneByOne(t, order)) {
			t.Fatal("fixture corpus output changed with processing order")
		}
	}
	t.Logf("fixture corpus: %d units, %d built-in rules, %d raw hits, %d not_assessed records",
		len(units), len(plans), len(first.Hits), len(first.NotAssessed))
}

// runOneByOne processes the units strictly in the given order and merges the
// outputs in unit-id order, as one Run does. Its runner is new, so state that
// a runner carried from one unit to the next would depend on this order.
func runOneByOne(t *testing.T, units []rules.RunUnit) rules.Output {
	t.Helper()
	r, err := rules.NewRunner(nil, rules.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]rules.Output{}
	for _, u := range units {
		out, err := r.Run(t.Context(), []rules.RunUnit{u})
		if err != nil {
			t.Fatal(err)
		}
		byID[u.ID] = out
	}
	var merged rules.Output
	for _, id := range slices.Sorted(maps.Keys(byID)) {
		merged.Hits = append(merged.Hits, byID[id].Hits...)
		merged.Diagnostics = append(merged.Diagnostics, byID[id].Diagnostics...)
		merged.NotAssessed = append(merged.NotAssessed, byID[id].NotAssessed...)
	}
	return merged
}

// fixtureCorpus reads the committed end-to-end corpus through discovery
// rows and the real model producers. No host configuration is consulted.
func fixtureCorpus(t *testing.T) []rules.RunUnit {
	t.Helper()
	root := os.DirFS("../../../testdata/fixtures/corpus")
	entries, err := fs.ReadDir(root, ".")
	if err != nil {
		t.Fatal(err)
	}
	var units []rules.RunUnit
	for _, entry := range entries {
		// windows-paths has no repository: it is a Windows drive that
		// internal/cli scans through an injected operating system. A
		// dot-directory is no fixture.
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || entry.Name() == "windows-paths" {
			continue
		}
		// realworld holds only its PENDING marker until its fixtures are
		// added and the marker is deleted; from then on it is read like any other.
		// Anything beside the marker fails, so the marker cannot hide fixtures.
		if _, err := fs.Stat(root, entry.Name()+"/PENDING"); err == nil && entry.Name() == "realworld" {
			if inside, err := fs.ReadDir(root, entry.Name()); err != nil || len(inside) != 1 {
				t.Fatalf("%s: PENDING must be the only entry while it exists (%d entries, %v)", entry.Name(), len(inside), err)
			}
			continue
		}
		data, err := fs.ReadFile(root, entry.Name()+"/tree.git-index.yaml")
		if err != nil {
			t.Fatal(err)
		}
		spec, err := gitindex.ParseSpec(data)
		if err != nil {
			t.Fatal(err)
		}
		files, err := gitindex.Synthesize(spec)
		if err != nil {
			t.Fatal(err)
		}
		index := gitindex.Parse(t.Context(), files.Index, spec.ObjectFormat)
		for _, tree := range []string{"tree", "home"} {
			fsys, err := fs.Sub(root, entry.Name()+"/"+tree)
			if err != nil {
				t.Fatal(err)
			}
			units = append(units, fixtureUnit(t, fsys, entry.Name()+"/"+tree, tree == "home", index))
		}
		repo, user := &units[len(units)-2], &units[len(units)-1]
		repo.Unit.UserNodes = model.NewIndex(model.NewIndex(user.Unit.Nodes...).ByKind("mcp_server")...)
		repo.Unit.UserUnparsed = user.Unit.Unparsed
	}
	return units
}

func fixtureUnit(t *testing.T, fsys fs.FS, id string, home bool, index gitindex.Index) rules.RunUnit {
	t.Helper()
	ui := parse.UnitInput{ID: id, Kind: "repository", OS: "linux", Mode: "local", Environment: "workstation", Tracked: index.Tracked}
	scope := "repo"
	if home {
		ui.Kind, ui.Tracked, scope = "user", nil, "user"
	}
	u := rules.RunUnit{
		ID: id, Facts: rules.Facts{Scopes: []string{"repo", "user"}, Inputs: []string{"local_filesystem"}},
		Env: rules.Env{Scan: model.NewMap([]model.Member{
			{Key: "os", Value: model.NewString("linux", "", model.Loc{})},
			{Key: "mode", Value: model.NewString("local", "", model.Loc{})},
			{Key: "scope", Value: model.NewString(scope, "", model.Loc{})},
			{Key: "environment", Value: model.NewString("workstation", "", model.Loc{})},
		}, model.Loc{})},
	}
	if !home {
		u.Facts.Inputs = append(u.Facts.Inputs, "git_index")
		u.Unit.Workspace = "/acme/" + strings.Split(id, "/")[0]
	}
	rows := map[string]discover.Row{}
	for _, row := range discover.Table() {
		prefix, ok := map[discover.Base]string{discover.BaseRepo: ""}[row.Base]
		if home {
			prefix, ok = map[discover.Base]string{
				discover.BaseClaude: ".claude/", discover.BaseCodex: ".codex/", discover.BaseClaudeJSON: "",
				discover.BaseHome: "", discover.BaseCursorCLI: ".cursor/", discover.BaseCopilot: ".copilot/",
				discover.BaseAppConfig: ".config/", discover.BaseZsh: "", discover.BaseFish: ".config/fish/",
			}[row.Base]
		}
		if !ok || row.NotRead != "" || row.Path.Linux == "" {
			continue
		}
		row.Base, row.Path.Linux = discover.BaseRepo, prefix+row.Path.Linux
		for _, pattern := range discover.RepoPatterns([]discover.Row{row}) {
			names, err := fs.Glob(fsys, fixturePath(pattern.Path, true))
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range names {
				logical := fixturePath(name, false)
				if home {
					logical = "~/" + logical
				}
				if _, seen := rows[logical]; seen {
					continue
				}
				info, err := fs.Stat(fsys, name)
				if err != nil {
					t.Fatal(err)
				}
				if info.IsDir() {
					continue
				}
				fi := parse.FileInput{
					Path: logical, Client: row.Client, Scope: model.Scope(row.Scope), Format: row.Format,
					Size: info.Size(), Keys: row.Keys, AlsoReadBy: row.AlsoReadBy, Settings: slices.Contains(row.Nodes, parse.KindSettings),
				}
				// Repository rules forbid reading .env*; keep those as unread
				// file nodes, never substitute invented content.
				if !row.NameOnly && !strings.HasPrefix(path.Base(logical), ".env") {
					if info.Size() > 1<<20 {
						t.Fatal("corpus file exceeds 1 MiB")
					}
					fi.Data, err = fs.ReadFile(fsys, name)
					if err != nil {
						t.Fatal(err)
					}
					fi.Parsed = true
				}
				ui.Files, rows[logical] = append(ui.Files, fi), row
			}
		}
	}
	slices.SortFunc(ui.Files, func(a, b parse.FileInput) int { return strings.Compare(a.Path, b.Path) })
	add := func(p parse.Produced) {
		u.Unit.Nodes = append(u.Unit.Nodes, p.Nodes...)
		for _, up := range p.Unparsed {
			u.Unit.Unparsed = append(u.Unit.Unparsed, rules.UnparsedFile{Path: up.Path, Kinds: up.Kinds})
		}
	}
	add(parse.ModelUnit(t.Context(), ui))
	for _, n := range slices.Clone(u.Unit.Nodes) {
		if n.Kind == parse.KindSettings && slices.Contains(rows[n.File].Nodes, parse.KindPermissionRule) {
			i := slices.IndexFunc(ui.Files, func(f parse.FileInput) bool { return f.Path == n.File })
			doc, _ := n.Root().Get("doc")
			u.Unit.Nodes = append(u.Unit.Nodes, parse.ModelPermissions(ui, ui.Files[i], doc)...)
		}
	}
	for _, f := range ui.Files {
		if slices.Contains(rows[f.Path].Nodes, parse.KindMCPServer) {
			add(parse.ModelMCPServers(t.Context(), ui, f, mcpid.Context{Home: "/home/alice", Workspace: u.Unit.Workspace}))
		}
		if slices.Contains(rows[f.Path].Nodes, parse.KindWorkflow) {
			add(parse.ModelWorkflowSteps(t.Context(), ui, f, parse.StepInput{}))
		}
	}
	add(parse.ModelDocs(t.Context(), ui))
	add(parse.ModelHooks(t.Context(), ui))
	add(parse.ModelCommands(t.Context(), ui, parse.CommandInput{Nodes: slices.Clone(u.Unit.Nodes)}))
	add(parse.ModelTrust(t.Context(), ui, parse.TrustEnv{Home: "/home/alice"}))
	u.Unit.Nodes = (&rules.Patterns{}).Annotate(u.Unit.Nodes)
	return u
}

func fixturePath(p string, encode bool) string {
	parts := strings.Split(p, "/")
	for i, part := range parts {
		if encode && strings.HasPrefix(part, ".") {
			parts[i] = "dot-" + strings.TrimPrefix(part, ".")
		} else if !encode && strings.HasPrefix(part, "dot-") {
			parts[i] = "." + strings.TrimPrefix(part, "dot-")
		}
	}
	return strings.Join(parts, "/")
}
