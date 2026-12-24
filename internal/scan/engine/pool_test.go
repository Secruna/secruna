// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/mcpid"
)

func TestScanSetsMemoryLimit(t *testing.T) {
	for _, initial := range []int64{128 << 20, 1 << 30} {
		t.Run(fmt.Sprint(initial), func(t *testing.T) {
			previous := debug.SetMemoryLimit(initial)
			t.Cleanup(func() { debug.SetMemoryLimit(previous) })
			_, _ = Scan(t.Context(), Options{Paths: []string{t.TempDir()}})
			// The design fixes 256 MiB, independently of the parser constant.
			// Scan overrides either a lower or higher process-wide limit and
			// leaves it installed even after returning an error.
			if got := debug.SetMemoryLimit(-1); got != 256<<20 {
				t.Fatalf("scan memory limit = %d, want %d", got, 256<<20)
			}
		})
	}
}

func TestPoolBoundsConcurrency(t *testing.T) {
	for _, procs := range []int{1, 8, 16} {
		previous := runtime.GOMAXPROCS(procs)
		synctest.Test(t, func(t *testing.T) {
			p := newPool()
			want := min(procs, 8)
			release := make(chan struct{})
			var active, peak, calls atomic.Int32
			done := make(chan error, 1)
			go func() {
				done <- p.run(t.Context(), 32, func(int) error {
					n := active.Add(1)
					for {
						old := peak.Load()
						if n <= old || peak.CompareAndSwap(old, n) {
							break
						}
					}
					<-release
					active.Add(-1)
					calls.Add(1)
					return nil
				})
			}()
			// All workers must be blocked before release: any surplus worker
			// has entered a job and is included in peak, independent of scheduling.
			synctest.Wait()
			blocked := active.Load()
			close(release)
			err := <-done
			p.close()
			if err != nil || int(blocked) != want || int(peak.Load()) != want || calls.Load() != 32 {
				t.Fatalf("GOMAXPROCS=%d: blocked=%d peak=%d calls=%d err=%v", procs, blocked, peak.Load(), calls.Load(), err)
			}
		})
		runtime.GOMAXPROCS(previous)
	}
}

// The nodes, diagnostics and unparsed facts a candidate leaves behind cannot
// reference a parse tree: every type reachable from them is walked, and only
// the listed parse types may occur. An interface or a function could hide a
// tree, so neither may occur either.
func TestCandidateModelsRetainNoParseTree(t *testing.T) {
	allowed := []reflect.Type{
		reflect.TypeFor[parse.Produced](), reflect.TypeFor[parse.Unparsed](), reflect.TypeFor[parse.Diagnostic](),
		reflect.TypeFor[parse.Location](), reflect.TypeFor[parse.Code](), reflect.TypeFor[parse.Class](), reflect.TypeFor[parse.Limit](),
	}
	parsePkg := reflect.TypeFor[parse.Tree]().PkgPath()
	retained := func(root reflect.Type) []string {
		var bad []string
		seen := map[reflect.Type]bool{}
		var walk func(reflect.Type)
		walk = func(typ reflect.Type) {
			if seen[typ] {
				return
			}
			seen[typ] = true
			if typ.PkgPath() == parsePkg && !slices.Contains(allowed, typ) {
				bad = append(bad, typ.String())
			}
			switch kind := typ.Kind(); {
			case slices.Contains([]reflect.Kind{reflect.Interface, reflect.Func, reflect.Chan, reflect.UnsafePointer}, kind):
				bad = append(bad, typ.String())
			case kind == reflect.Map:
				walk(typ.Key())
				walk(typ.Elem())
			case slices.Contains([]reflect.Kind{reflect.Pointer, reflect.Slice, reflect.Array}, kind):
				walk(typ.Elem())
			case kind == reflect.Struct:
				for i := range typ.NumField() {
					walk(typ.Field(i).Type)
				}
			}
		}
		walk(root)
		return bad
	}
	if bad := retained(reflect.TypeFor[parse.Tree]()); !slices.Contains(bad, "parse.Node") {
		t.Fatalf("positive control: the walk of a parse tree reports %v, want parse.Node among them", bad)
	}
	if bad := retained(reflect.TypeOf(candidateModels).Out(0)); len(bad) != 0 {
		t.Errorf("candidate models can retain %v", bad)
	}
}

func TestPoolFailsClosed(t *testing.T) {
	p := newPool()
	defer p.close()
	if err := p.run(t.Context(), 1, func(int) error { panic("fixture content") }); err == nil || err.Error() != "engine: worker failed" {
		t.Fatalf("panic was not converted to a fixed error: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := p.run(ctx, 4, func(int) error { t.Error("cancelled work ran"); return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled pool: %v", err)
	}
	want := errors.New("first input error")
	if err := p.run(t.Context(), 4, func(i int) error {
		if i == 0 {
			return want
		}
		return errors.New("later input error")
	}); !errors.Is(err, want) {
		t.Fatalf("error order depends on scheduling: %v", err)
	}
}

func TestPoolPreservesAggregateClientFacts(t *testing.T) {
	p := newPool()
	defer p.close()
	for _, data := range [][]string{
		{`{}`, `{}`},
		{`{`, `{}`},
		{`{`, `{"permissions":{"disableBypassPermissionsMode":"disable"}}`},
	} {
		ui := parse.UnitInput{ID: "user", Kind: "user", OS: "linux", Mode: "local"}
		files := make([]walked, len(data))
		for i, text := range data {
			ui.Files = append(ui.Files, parse.FileInput{Path: fmt.Sprintf("managed-%d.json", i), Client: "claude-code", Scope: model.ScopeManaged, Format: "json", Settings: true, Parsed: true, Data: []byte(text)})
		}
		produced, err := candidateModels(t.Context(), p, ui, files, mcpid.Context{}, parse.TrustEnv{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		want := parse.ModelUnit(t.Context(), ui).Nodes
		want = slices.DeleteFunc(want, func(n model.Node) bool { return n.Kind != parse.KindUnit && n.Kind != parse.KindClient })
		wantJSON, err := json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		gotJSON, err := json.Marshal(unitHeaders(t.Context(), ui, produced))
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(string(wantJSON), string(gotJSON)); diff != "" {
			t.Errorf("aggregate client facts (-serial +parallel):\n%s", diff)
		}
	}
}

func TestParallelUnitsDeterministic(t *testing.T) {
	workflow, err := os.ReadFile("../../../rules/SCN-601.tests/tp-3-unknown/tree/dot-github/workflows/audit.yml")
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for i := range 3 {
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, ".git"), 0o750); err != nil {
			t.Fatal(err)
		}
		config := fmt.Sprintf("[remote \"origin\"]\nurl = https://example.com/acme/repo-%d.git\n", i)
		for name, text := range map[string]string{
			".git/config":                 config,
			".mcp.json":                   `{"mcpServers":{"example":{"command":"npx","args":["-y","@acme/server"]}}}`,
			".github/workflows/audit.yml": string(workflow),
		} {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		paths = append(paths, root)
	}
	var catalogue rules.Catalogue
	rs, err := catalogue.Rules()
	if err != nil {
		t.Fatal(err)
	}
	rs = slices.Clone(rs)
	slices.Reverse(rs)
	previous := runtime.GOMAXPROCS(1)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	want, err := Scan(t.Context(), Options{Paths: paths, Rules: rs})
	if err != nil || len(want.Units) != 3 || len(want.Findings) == 0 {
		t.Fatalf("serial scan: units=%d findings=%d err=%v", len(want.Units), len(want.Findings), err)
	}
	runtime.GOMAXPROCS(8)
	slices.Reverse(paths)
	got, err := Scan(t.Context(), Options{Paths: paths, Rules: rs})
	if err != nil {
		t.Fatal(err)
	}
	// The model nodes carry unexported fields; compare them too.
	if diff := cmp.Diff(want, got, compareAll()); diff != "" {
		t.Errorf("multi-unit scan (-1 +8), reversed input order:\n%s", diff)
	}
	if slices.IsSortedFunc(rs, func(a, b *rules.Rule) int { return strings.Compare(a.ID, b.ID) }) {
		t.Error("Scan mutated the caller's rule order")
	}
	t.Logf("3 units, %d findings: identical results with 1 and 8 workers", len(got.Findings))
}

func TestModelUnitKeepsCrossFileHooks(t *testing.T) {
	p := newPool()
	defer p.close()
	files := []walked{
		{File: discover.File{Path: ".claude/settings.json", Pattern: discover.Pattern{Client: "claude-code", Format: "json", Scope: "project"}, Content: []byte(`{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"echo example"}]}]}}`)}, row: discover.Row{Nodes: []string{parse.KindSettings}}},
		{File: discover.File{Path: ".github/copilot/agents/example.agent.md", Pattern: discover.Pattern{Client: "copilot", Format: "markdown", Scope: "project"}, Content: []byte("# Example\n")}},
	}
	var result Result
	u, err := modelUnit(t.Context(), parse.UnitInput{ID: "local/acme", Kind: "repository"}, files, mcpid.Context{}, parse.TrustEnv{}, nil, &result, p)
	if err != nil {
		t.Fatal(err)
	}
	hooks := model.NewIndex(u.Nodes...).ByKind(parse.KindHook)
	if len(hooks) != 1 || !slices.Contains(hooks[0].AlsoReadBy, "copilot") {
		t.Fatalf("shared-client hook context lost: %v", hooks)
	}
}

// Hooks are modelled with their file, under that file's own parse budget, so
// one slow file cannot use up the budget of the others. The one fact a hook
// needs from another file, that the repository configures Copilot, still
// reaches it.
func TestCandidateModelsHoldTheHooksOfTheirFile(t *testing.T) {
	p := newPool()
	defer p.close()
	hook := `{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"echo example"}]}]}}`
	ui := parse.UnitInput{ID: "local/acme", Kind: "repository", Files: []parse.FileInput{
		{Path: ".claude/settings.json", Client: "claude-code", Scope: "project", Format: "json", Settings: true, Parsed: true, Data: []byte(hook)},
		{Path: ".claude/settings.local.json", Client: "claude-code", Scope: "local", Format: "json", Settings: true, Parsed: true, Data: []byte(`{"hooks":[]}`)},
		{Path: ".github/copilot/agents/example.agent.md", Client: "copilot", Scope: "project", Format: "markdown", Parsed: true, Data: []byte("# Example\n")},
	}}
	got, err := candidateModels(t.Context(), p, ui, make([]walked, len(ui.Files)), mcpid.Context{}, parse.TrustEnv{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var hooks, unparsed []string
	for i, m := range got {
		for _, produced := range m {
			for _, n := range produced.Nodes {
				if n.Kind == parse.KindHook {
					hooks = append(hooks, fmt.Sprintf("%d %s %v", i, n.File, n.AlsoReadBy))
				}
			}
			for _, u := range produced.Unparsed {
				if slices.Contains(u.Kinds, parse.KindHook) {
					unparsed = append(unparsed, fmt.Sprintf("%d %s", i, u.Path))
				}
			}
		}
	}
	if diff := cmp.Diff([]string{"0 .claude/settings.json [copilot]"}, hooks); diff != "" {
		t.Errorf("hook nodes by candidate (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"1 .claude/settings.local.json"}, unparsed); diff != "" {
		t.Errorf("unparsed hooks by candidate (-want +got):\n%s", diff)
	}
}

// redactedProbe is a probe with the digest of its secret instead of the secret.
type redactedProbe struct {
	Pattern string
	Loc     model.Loc
	Digest  [sha256.Size]byte
}

// compareAll makes cmp compare unexported fields too. A probe is compared by
// the digest of its secret, so that a diff never shows the secret.
func compareAll() cmp.Option {
	return cmp.Options{
		cmp.Exporter(func(reflect.Type) bool { return true }),
		cmp.Transformer("redactProbe", func(p model.Probe) redactedProbe {
			secret := reflect.ValueOf(p).FieldByName("secret").String()
			return redactedProbe{Pattern: p.Pattern(), Loc: p.Loc(), Digest: sha256.Sum256([]byte(secret))}
		}),
	}
}

func TestCompareAllHidesSecrets(t *testing.T) {
	first, second := token(0), token(1)
	a := model.NewString(first, "token", model.Loc{Line: 1})
	b := model.NewString(second, "token", model.Loc{Line: 1})
	if _, ok := a.Secret(); !ok {
		t.Fatal("the synthetic value holds no probe")
	}
	if diff := cmp.Diff(a, a, compareAll()); diff != "" {
		t.Errorf("equal probes differ:\n%s", diff)
	}
	diff := cmp.Diff(a, b, compareAll())
	if diff == "" {
		t.Error("probes of different secrets compare equal")
	}
	if windows(diff, first, 6) || windows(diff, second, 6) {
		t.Error("diff shows the secret of a probe")
	}
}
