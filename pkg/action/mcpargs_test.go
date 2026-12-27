// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/schema"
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

// TestMCPArgsOtherAuthority: a value with an authority that is not a URL of a listed scheme
// gives the host of the authority and stays a path, so neither rule set is bypassed.
func TestMCPArgsOtherAuthority(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, value, host, scheme string
		unresolved                bool
	}{
		{"scheme-relative", "//metadata.internal.test/x", "metadata.internal.test", "", false},
		{"scheme-relative with a backslash", `//metadata.internal.test\x`, "metadata.internal.test", "", false},
		{"UNC path", `\\files.internal.test\x`, "", "", false},
		{"scheme-relative decimal address", "//2852039166/x", "169.254.169.254", "", false},
		{"postgres", "postgres://app:pw@DB.internal.test:5432/app", "db.internal.test", "postgres", false},
		{"redis", "redis://cache.internal.test", "cache.internal.test", "redis", false},
		{"ldap", "ldap://dir.internal.test/dc=x", "dir.internal.test", "ldap", false},
		{"smb", "smb://files.internal.test/share", "files.internal.test", "smb", false},
		{"s3", "s3://bucket/key", "bucket", "s3", false},
		{"gopher", " gopher://169.254.169.254/x", "169.254.169.254", "gopher", false},
		{"nested scheme", "jdbc:postgresql://db.internal.test/app", "db.internal.test", "postgresql", false},
		{"letter outside ASCII before the scheme", "é2ab://db.internal.test/x", "db.internal.test", "ab", false},
		{"option", "--proxy=http://169.254.169.254/x", "169.254.169.254", "http", false},
		{"scheme longer than the schema holds", "averyveryverylongscheme://db.internal.test/x", "db.internal.test", "", false},
		{"several hosts", "mongodb://a.internal.test:1,b.internal.test:2/x", unknownName, "mongodb", true},
		{"traversal behind an authority", "x-y://h/../../../../.aws/credentials", "h", "x-y", false},
		{"comment", "// Package a/b does", "", "", false},
		{"three slashes", "///srv/data", "", "", false},
		{"double slash inside a path", "docs//readme.md", "", "", false},
		{"plain path", "/srv/data", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			a := normaliseArgs(t, fakeEnv(normVector{}), "mcp__any__get", map[string]any{"v": tc.value})
			want := []schema.HostRef{}
			if tc.host != "" {
				want = append(want, schema.HostRef{Host: tc.host, Scheme: tc.scheme, Source: "mcp_argument"})
			}
			got := []schema.HostRef{}
			for _, h := range a.Hosts {
				h.Port = 0
				got = append(got, h)
			}
			if !slices.Equal(got, want) || len(a.Paths) != 1 || a.PathsUnresolved != tc.unresolved {
				t.Errorf("%q: hosts %s, paths %s, unresolved %v; want hosts %s, one path, unresolved %v",
					tc.value, pretty(a.Hosts), pretty(a.Paths), a.PathsUnresolved, pretty(want), tc.unresolved)
			}
		})
	}
}

// TestMCPArgsFileURL: a file URL gives the path it names, or marks the Action; it is never
// read as a path relative to the working directory.
func TestMCPArgsFileURL(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, os, value, path string
		unresolved            bool
	}{
		{"absolute", goosDarwin, "file:///srv/data", "/srv/data", false},
		{"one slash", goosDarwin, "file:/srv/data", "/srv/data", false},
		{"localhost", goosDarwin, "file://LOCALHOST/srv/data", "/srv/data", false},
		{"escaped", goosDarwin, "file:///srv/%64ata", "/srv/data", false},
		{"opaque relative", goosDarwin, "file:.secruna/policy.yaml", "", true},
		{"opaque home", goosDarwin, "file:~/x", "", true},
		{"empty", goosDarwin, "file://", "", true},
		{"invalid escape", goosDarwin, "file:///srv/%zz", "", true},
		{"home in the place of the host", goosDarwin, "file://~/x", "/x", true},
		{"directory in the place of the host", goosDarwin, "file://.secruna/policy.yaml", "/policy.yaml", true},
		{"another host", goosDarwin, "file://files.internal.test/srv/data", "/srv/data", true},
		{"Windows drive", goosWindows, "file:///C:/Users/a/.aws/credentials", "c:/users/a/.aws/credentials", false},
		{"Windows drive in the place of the host", goosWindows, "file://C:/Users/a/x", "c:/users/a/x", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			env := fakeEnv(normVector{})
			env.OS = tc.os
			a := normaliseArgs(t, env, "mcp__files__open", map[string]any{"uri": tc.value})
			got := ""
			if len(a.Paths) > 0 {
				got = a.Paths[0].Path
			}
			if got != tc.path || len(a.Paths) > 1 || len(a.Hosts) != 0 || a.PathsUnresolved != tc.unresolved {
				t.Errorf("%q: paths %s, hosts %s, unresolved %v; want %q, no host, %v",
					tc.value, pretty(a.Paths), pretty(a.Hosts), a.PathsUnresolved, tc.path, tc.unresolved)
			}
		})
	}
}
