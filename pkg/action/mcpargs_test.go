// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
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
// directory tree, split into the two shares that guard-classification §1 rule 4 budgets
// separately: secret detection over the arguments (1.0 ms p50, 4.0 ms p95) and the rest of
// normalisation, the walk of the arguments and path resolution included (1.0 ms p50, 3.0 ms
// p95). Each iteration times Normalise and then secret detection alone over the same decoded
// input; the normalisation share is the difference.
func BenchmarkNormaliseMCP50(b *testing.B) {
	const (
		normP50, normP95       = time.Millisecond, 3 * time.Millisecond
		secretsP50, secretsP95 = time.Millisecond, 4 * time.Millisecond
	)

	_, envOf := diskEnv(b)
	env := envOf(normVector{})
	input := mcpArgs50(env.Home)
	payload, err := json.Marshal(map[string]any{
		"session_id": "s-1", "cwd": env.Home + "/src/app", "hook_event_name": "PreToolUse",
		"tool_name": "mcp__files__read_multiple_files", "tool_use_id": "toolu_1", "tool_input": input,
	})
	if err != nil {
		b.Fatal(err)
	}
	decoded, err := json.Marshal(input)
	if err != nil {
		b.Fatal(err)
	}
	var args map[string]any
	if err := json.Unmarshal(decoded, &args); err != nil {
		b.Fatal(err)
	}

	a, err := Normalise("claude-code", "PreToolUse", payload, env)
	if err != nil {
		b.Fatal(err)
	}
	if len(a.Paths) != 37 || len(a.Hosts) != 10 || a.PathsUnresolved {
		b.Fatalf("%d paths, %d hosts, unresolved %v; want 37, 10 and false", len(a.Paths), len(a.Hosts), a.PathsUnresolved)
	}

	norm, scan := make([]time.Duration, 0, b.N), make([]time.Duration, 0, b.N)
	b.ResetTimer()
	for b.Loop() {
		start := b.Elapsed()
		if _, err := Normalise("claude-code", "PreToolUse", payload, env); err != nil {
			b.Fatal(err)
		}
		mid := b.Elapsed()
		sb := builder{a: &Action{}, row: clientRow{Kind: kindMCP}, input: args}
		sb.secrets()
		end := b.Elapsed()
		norm, scan = append(norm, max(mid-start-(end-mid), 0)), append(scan, end-mid)
	}

	pct := func(d []time.Duration) (time.Duration, time.Duration) {
		slices.Sort(d)
		return d[len(d)/2], d[len(d)*95/100]
	}
	n50, n95 := pct(norm)
	s50, s95 := pct(scan)
	b.ReportMetric(float64(n50.Microseconds())/1000, "norm-p50-ms")
	b.ReportMetric(float64(n95.Microseconds())/1000, "norm-p95-ms")
	b.ReportMetric(float64(s50.Microseconds())/1000, "secrets-p50-ms")
	b.ReportMetric(float64(s95.Microseconds())/1000, "secrets-p95-ms")
	if len(norm) < 100 {
		return
	}
	if n50 > normP50 || n95 > normP95 {
		b.Errorf("normalisation p50 = %v, p95 = %v; the budget is %v and %v", n50, n95, normP50, normP95)
	}
	if s50 > secretsP50 || s95 > secretsP95 {
		b.Errorf("secret detection p50 = %v, p95 = %v; the budget is %v and %v", s50, s95, secretsP50, secretsP95)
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

// TestMCPFileURLServer: the server of a file URL adds a path beside the local one and never
// replaces it (guard-classification §3.4 rule 1, §4.2 step 5). A server that gives no path
// marks the Action.
func TestMCPFileURLServer(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})
	env.Vars = map[string]string{"HOME": vectorHome}
	home := strings.ToLower(vectorHome) // the fake host folds case (§4.2 step 9)

	for _, tc := range []struct {
		name, tool, value string
		want              []string
		unresolved        bool
	}{
		{"no server", "open", "file:///srv/a.txt", []string{"read /srv/a.txt"}, false},
		{"localhost", "open", "file://LOCALHOST/srv/a.txt", []string{"read /srv/a.txt"}, false},
		{"server", "open", "file://Files.example.com/srv/a.txt", []string{"read /srv/a.txt", "read //files.example.com/srv/a.txt"}, false},
		{"server with a port", "open", "file://files.example.com:445/srv/a.txt", []string{"read /srv/a.txt", "read //files.example.com/srv/a.txt"}, false},
		{"write", "write_file", "file://files.example.com/srv/a.txt", []string{"write /srv/a.txt", "write //files.example.com/srv/a.txt"}, false},
		{"tilde", "open", "file://~/notes.txt", []string{"read /notes.txt", "read " + home + "/notes.txt"}, false},
		{"another user's home", "open", "file://~bob/notes.txt", []string{"read /notes.txt"}, true},
		{"no share", "open", "file://files.example.com/", []string{"read /"}, true},
		{"home variable", "open", "file://$HOME/notes.txt", []string{"read /notes.txt", "read " + home + "/notes.txt"}, false},
		{"unknown variable", "open", "file://$NOWHERE/notes.txt", []string{"read /notes.txt"}, true},
		{"server that is no DNS name", "open", "file://file_server/srv/a.txt", []string{"read /srv/a.txt", "read //file_server/srv/a.txt"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := normaliseArgs(t, env, "mcp__files__"+tc.tool, map[string]any{"uri": tc.value})
			got := []string{}
			for _, p := range a.Paths {
				got = append(got, p.Op+" "+p.Path)
			}
			if !slices.Equal(got, tc.want) || a.PathsUnresolved != tc.unresolved || len(a.Hosts) != 0 {
				t.Errorf("%s: paths %q, unresolved %v, hosts %s; want %q, %v and none", tc.value, got, a.PathsUnresolved, pretty(a.Hosts), tc.want, tc.unresolved)
			}
		})
	}
}
