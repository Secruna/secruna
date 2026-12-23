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

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/mcpid"
)

func TestScanSetsMemoryLimit(t *testing.T) {
	previous := debug.SetMemoryLimit(1 << 30)
	t.Cleanup(func() { debug.SetMemoryLimit(previous) })
	_, _ = Scan(t.Context(), Options{Paths: []string{t.TempDir()}})
	if got := debug.SetMemoryLimit(-1); got != parse.MemoryLimitBytes {
		t.Fatalf("scan memory limit = %d, want %d", got, parse.MemoryLimitBytes)
	}
}

func TestPoolBoundsConcurrency(t *testing.T) {
	for _, procs := range []int{1, 8, 16} {
		previous := runtime.GOMAXPROCS(procs)
		p := newPool()
		want := min(procs, 8)
		entered, release := make(chan struct{}, 32), make(chan struct{})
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
				entered <- struct{}{}
				<-release
				active.Add(-1)
				calls.Add(1)
				return nil
			})
		}()
		for range want {
			<-entered
		}
		close(release)
		err := <-done
		p.close()
		runtime.GOMAXPROCS(previous)
		if err != nil || int(peak.Load()) != want || calls.Load() != 32 {
			t.Fatalf("GOMAXPROCS=%d: peak=%d calls=%d err=%v", procs, peak.Load(), calls.Load(), err)
		}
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
