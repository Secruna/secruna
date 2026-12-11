// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"
)

// mcpArgs50 is the input of an MCP call with 50 arguments: 25 paths (half of them nested),
// 10 URLs and 15 plain values.
func mcpArgs50(home string) map[string]any {
	args := map[string]any{}
	for i := range 25 {
		word := fmt.Sprintf("%s/src/app/src/dir%d/file%d.txt", home, i%5, i)
		if i%2 == 1 {
			args[fmt.Sprintf("path%02d", i)] = map[string]any{"target": []any{"./notes/" + fmt.Sprint(i) + ".md", word}}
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
	return args
}

// BenchmarkNormaliseMCP50 measures Normalise of an MCP call with 50 arguments against a real
// directory tree. It enforces the normalisation budget of guard-classification §1 rule 4
// (1.0 ms p50, 3.0 ms p95), including the work done by Normalise on MCP arguments.
func BenchmarkNormaliseMCP50(b *testing.B) {
	const p50Budget, p95Budget = time.Millisecond, 3 * time.Millisecond

	_, envOf := diskEnv(b)
	env := envOf(normVector{})
	payload, err := json.Marshal(map[string]any{
		"session_id": "s-1", "cwd": env.Home + "/src/app", "hook_event_name": "PreToolUse",
		"tool_name": "mcp__files__read_multiple_files", "tool_use_id": "toolu_1", "tool_input": mcpArgs50(env.Home),
	})
	if err != nil {
		b.Fatal(err)
	}

	a, err := Normalise("claude-code", "PreToolUse", payload, env)
	if err != nil {
		b.Fatal(err)
	}
	if len(a.Paths) != 37 || len(a.Hosts) != 10 || a.PathsUnresolved {
		b.Fatalf("%d paths, %d hosts, unresolved %v; want 37, 10 and false", len(a.Paths), len(a.Hosts), a.PathsUnresolved)
	}

	durations := make([]time.Duration, 0, b.N)
	last := time.Duration(0)

	b.ResetTimer()

	for b.Loop() {
		if _, err := Normalise("claude-code", "PreToolUse", payload, env); err != nil {
			b.Fatal(err)
		}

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

// TestMCPWriteVerbKeepsCredentialRead: a write verb in the tool name or in the argument key
// makes a path argument a write (guard-classification §3.4 rule 2), but it never hides that
// a credential file is named: a path in the scope secrets is a read as well, with the same
// pointer, so a rule on reads of secrets sees it. A path outside secrets stays one write, and
// a read tool stays one read.
func TestMCPWriteVerbKeepsCredentialRead(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})

	scopes, err := newScopes(PathContext{OS: env.OS, Home: env.Home, Env: env.Vars}, nil, nil, *env.host)
	if err != nil {
		t.Fatal(err)
	}

	ops := func(a Action, pointer string) []string {
		var out []string

		for _, p := range a.Paths {
			if p.ArgPointer == pointer {
				out = append(out, p.Op+" secrets="+fmt.Sprint(scopes.InScope(p.Path, ScopeSecrets)))
			}
		}

		slices.Sort(out)

		return out
	}

	both := []string{"read secrets=true", "write secrets=true"}

	for _, tc := range []struct {
		name, tool, key, value string
		want                   []string
	}{
		{"write verb in the tool name", "mcp__vault__write_secret", "source", "~/.aws/credentials", both},
		{"both verbs in the tool name", "mcp__files__copy_file", "source", "~/.ssh/id_ed25519", both},
		{"write verb in the key", "mcp__files__sync", "upload_from", "~/.netrc", both},
		{"a secret name anywhere", "mcp__files__save_file", "path", "./deploy/.env", both},
		{"file URL", "mcp__vault__put", "source", "file://" + vectorHome + "/.aws/credentials", both},
		{"write outside secrets", "mcp__files__write_file", "path", "./notes.md", []string{"write secrets=false"}},
		{"read tool", "mcp__files__read_text_file", "path", "~/.aws/credentials", []string{"read secrets=true"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := normaliseArgs(t, env, tc.tool, map[string]any{tc.key: tc.value, "name": "deploy"})
			if got := ops(a, "/"+tc.key); !slices.Equal(got, tc.want) || a.PathsUnresolved {
				t.Errorf("%s {%s: %s}: %v (unresolved %v); want %v", tc.tool, tc.key, tc.value, got, a.PathsUnresolved, tc.want)
			}
		})
	}
}
