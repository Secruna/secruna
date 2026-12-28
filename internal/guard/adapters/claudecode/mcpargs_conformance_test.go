// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claudecode

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/schema/conformance"
)

// The MCP-P vectors of SG-5 (SEC-27; guard-classification §3.4): every path-like or URL
// string in the arguments of an MCP call reaches paths or hosts, and the path and host rules,
// including the built-in self-protection and secrets rules, decide on it. The built-in layer
// and the protected set are the ones the hook ships (selfprotect.Builtin and Protected), not a
// copy, so a change to the shipped self-protection shows here.
const (
	mcpArgsDir    = "../../../../testdata/conformance"
	mcpArgsFile   = "action/mcpargs.jsonl"
	mcpArgsPolicy = mcpArgsDir + "/policies/mcpargs-fixture.yaml"
)

type mcpArgsVector struct {
	ID     string         `json:"id"`
	Origin string         `json:"origin"`
	Why    string         `json:"why"`
	Tool   string         `json:"tool"`
	Args   map[string]any `json:"args"`
	Expect struct {
		Paths []struct {
			Path       string `json:"path"`
			Op         string `json:"op"`
			ArgPointer string `json:"arg_pointer"`
		} `json:"paths"`
		Hosts []struct {
			Host   string `json:"host"`
			Scheme string `json:"scheme"`
		} `json:"hosts"`
		PathsUnresolved bool `json:"paths_unresolved"`
	} `json:"expect"`
	Decision struct {
		Decision string `json:"decision"`
		RuleID   string `json:"rule_id"`
	} `json:"decision"`
}

// mcpArgsHome is a real home directory with the workspace ~/src/app, free of symbolic links,
// so that NormalisePath resolves against the disk as the hook does.
func mcpArgsHome(t *testing.T) string {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "src", "app"), 0o750); err != nil {
		t.Fatal(err)
	}
	return filepath.ToSlash(home)
}

func mcpArgsCompiled(t testing.TB, ctx action.PathContext, roots []string) *policy.Compiled {
	t.Helper()
	userText, err := os.ReadFile(mcpArgsPolicy)
	if err != nil {
		t.Fatal(err)
	}
	user, err := policy.Parse(userText, policy.Options{File: filepath.Base(mcpArgsPolicy), Layer: policy.LayerUser})
	if err != nil {
		t.Fatalf("%s: %v", mcpArgsPolicy, err)
	}
	host := selfprotect.Host{
		OS: ctx.OS, Home: ctx.Home, GuardHome: ctx.Home + "/.secruna",
		Resolve: func(p string) (string, bool) {
			n, info := action.NormalisePath(p, ctx)
			return n, !info.Unresolved
		},
	}
	builtin, err := selfprotect.Builtin(host)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := selfprotect.Protected(host)
	if err != nil {
		t.Fatal(err)
	}
	e := policy.Merge([]policy.Source{{Doc: builtin}, {Doc: user}}, policy.MergeOptions{RepoTrusted: true})
	c, err := policy.Compile(e, policy.CompileOptions{
		Engine:     policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1},
		Digests:    map[string]string{user.File: policy.Digest(userText)},
		CompiledAt: "2026-11-28T12:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := action.NewScopes(ctx, roots, guard)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Bind(policy.Sets{Builtin: scopes, Paths: ctx, WorkspaceRoots: roots}); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestMCPArgsConformance(t *testing.T) {
	t.Parallel()

	home := mcpArgsHome(t)
	f, err := conformance.Load(os.DirFS(mcpArgsDir), mcpArgsFile, conformance.Placeholders{Home: home})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) < 28 {
		t.Fatalf("%d vectors, want at least 28", len(f.Vectors))
	}

	env := action.Env{
		OS: runtime.GOOS, Home: home, Mode: "interactive", ModeSource: "default",
		Time: &schema.ActionTime{Local: "2026-11-28T12:00:00", Weekday: "sat"},
	}
	compiled := mcpArgsCompiled(t, action.PathContext{OS: env.OS, Home: home}, []string{home + "/src/app"})
	// The expected path is folded where NormalisePath folds (§4.2 step 9: macOS and Windows);
	// the path found is compared as it is, so a wrong case fails on Linux.
	fold := func(s string) string { return s }
	if env.OS == "darwin" || env.OS == "windows" {
		fold = strings.ToLower
	}

	for _, line := range f.Vectors {
		t.Run(line.ID, func(t *testing.T) {
			t.Parallel()

			var v mcpArgsVector
			if err := line.Decode(&v); err != nil || v.Why == "" || v.Tool == "" || v.Args == nil {
				t.Fatalf("invalid vector: %v", err)
			}
			stdin, err := json.Marshal(map[string]any{
				"session_id": "s-1", "cwd": home + "/src/app", "permission_mode": "default",
				"hook_event_name": EventPreToolUse, "tool_name": v.Tool, "tool_use_id": "toolu_1", "tool_input": v.Args,
			})
			if err != nil {
				t.Fatal(err)
			}
			p, err := Decode(EventPreToolUse, stdin, Options{})
			if err != nil {
				t.Fatal(err)
			}
			a, err := p.Action(env)
			if err != nil {
				t.Fatal(err)
			}
			if a.Kind != "mcp_call" {
				t.Fatalf("kind = %q, want mcp_call", a.Kind)
			}

			type pathRef struct{ Path, Op, ArgPointer, Source string }
			type hostRef struct{ Host, Scheme, Source string }
			gotPaths, wantPaths := []pathRef{}, []pathRef{}
			for _, r := range a.Paths {
				gotPaths = append(gotPaths, pathRef{r.Path, r.Op, r.ArgPointer, r.Source})
			}
			for _, r := range v.Expect.Paths {
				wantPaths = append(wantPaths, pathRef{fold(r.Path), r.Op, r.ArgPointer, "mcp_argument"})
			}
			gotHosts, wantHosts := []hostRef{}, []hostRef{}
			for _, h := range a.Hosts {
				gotHosts = append(gotHosts, hostRef{h.Host, h.Scheme, h.Source})
			}
			for _, h := range v.Expect.Hosts {
				wantHosts = append(wantHosts, hostRef{h.Host, h.Scheme, "mcp_argument"})
			}
			if diff := cmp.Diff(wantPaths, gotPaths); diff != "" {
				t.Errorf("paths (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(wantHosts, gotHosts); diff != "" {
				t.Errorf("hosts (-want +got):\n%s", diff)
			}
			if a.PathsUnresolved != v.Expect.PathsUnresolved {
				t.Errorf("paths_unresolved = %v, want %v", a.PathsUnresolved, v.Expect.PathsUnresolved)
			}
			if err := action.Validate(a); err != nil {
				t.Errorf("invalid action: %v", err)
			}

			d := compiled.Evaluate(policy.Subject{Action: &a})
			if d.Decision != v.Decision.Decision || d.RuleID != v.Decision.RuleID {
				t.Errorf("decision = %s by %s, want %s by %s", d.Decision, d.RuleID, v.Decision.Decision, v.Decision.RuleID)
			}
		})
	}
}

// BenchmarkHookMCPCall50 is the in-process part of the hook latency benchmark for an MCP call
// with 50 arguments (25 paths, half of them nested, 10 URLs, 15 plain values): decode, normalise
// against a real directory tree and evaluate under the built-in layer. It fails above the per
// hook process budget of guard-runtime §20.1 item 5 (p50 20 ms, p95 50 ms); the process
// start that tools/benchhook adds is not in it.
func BenchmarkHookMCPCall50(b *testing.B) {
	const p50Budget, p95Budget = 20 * time.Millisecond, 50 * time.Millisecond

	home, err := filepath.EvalSymlinks(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	home = filepath.ToSlash(home)
	args := map[string]any{}
	for i := range 25 {
		dir := filepath.Join(home, "src", "app", "src", fmt.Sprint("dir", i%5))
		if err := os.MkdirAll(dir, 0o750); err != nil {
			b.Fatal(err)
		}
		word := filepath.ToSlash(filepath.Join(dir, fmt.Sprintf("file%d.txt", i)))
		if i%2 == 1 {
			args[fmt.Sprintf("path%02d", i)] = map[string]any{"target": []any{fmt.Sprintf("./notes/%d.md", i), word}}
			continue
		}
		args[fmt.Sprintf("path%02d", i)] = word
	}
	for i := range 10 {
		args[fmt.Sprintf("url%02d", i)] = fmt.Sprintf("https://host%d.example.com/api/v1/items?page=%d", i, i)
	}
	for i := range 15 {
		args[fmt.Sprintf("text%02d", i)] = fmt.Sprintf("plain value number %d", i)
	}
	stdin, err := json.Marshal(map[string]any{
		"session_id": "s-1", "cwd": home + "/src/app", "permission_mode": "default", "hook_event_name": EventPreToolUse,
		"tool_name": "mcp__files__read_multiple_files", "tool_use_id": "toolu_1", "tool_input": args,
	})
	if err != nil {
		b.Fatal(err)
	}
	env := action.Env{
		OS: runtime.GOOS, Home: home, Mode: "interactive", ModeSource: "default",
		Time: &schema.ActionTime{Local: "2026-11-28T12:00:00", Weekday: "sat"},
	}
	compiled := mcpArgsCompiled(b, action.PathContext{OS: env.OS, Home: home}, []string{home + "/src/app"})
	call := func() schema.Decision {
		p, err := Decode(EventPreToolUse, stdin, Options{})
		if err != nil {
			b.Fatal(err)
		}
		a, err := p.Action(env)
		if err != nil {
			b.Fatal(err)
		}
		if len(a.Paths) != 37 || len(a.Hosts) != 10 || a.PathsUnresolved {
			b.Fatalf("%d paths, %d hosts, unresolved %v; want 37, 10 and false", len(a.Paths), len(a.Hosts), a.PathsUnresolved)
		}
		return compiled.Evaluate(policy.Subject{Action: &a})
	}
	if d := call(); d.Decision != "ask" {
		b.Fatalf("decision %s by %s, want ask", d.Decision, d.RuleID)
	}

	durations := make([]time.Duration, 0, b.N)
	last := time.Duration(0)
	b.ResetTimer()
	for b.Loop() {
		call()
		now := b.Elapsed()
		durations = append(durations, now-last)
		last = now
	}
	slices.Sort(durations)
	p50, p95 := durations[len(durations)/2], durations[len(durations)*95/100]
	b.ReportMetric(float64(p50.Microseconds())/1000, "p50-ms")
	b.ReportMetric(float64(p95.Microseconds())/1000, "p95-ms")
	if len(durations) >= 100 && (p50 > p50Budget || p95 > p95Budget) {
		b.Errorf("p50 = %v, p95 = %v; the budget is %v and %v", p50, p95, p50Budget, p95Budget)
	}
}
