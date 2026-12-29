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
		{"s3", "s3://bucket/key", s3Host, "s3", false},
		{"s3 option", "--from=s3://bucket/key", s3Host, "s3", false},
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
		{"scp form", "git@Git.internal.test:acme/app.git", "git.internal.test", "ssh", false},
		{"scp form with a home path", "git@git.internal.test:~/app.git", "git.internal.test", "ssh", false},
		{"scp form with a decimal address", "git@2852039166:acme/app.git", "169.254.169.254", "ssh", false},
		{"scoped package", "@acme/app@1.0", "", "", false},
		{"at sign and colon behind a slash", "docs/a@b:c", "", "", false},
		{"at sign without a colon", "alice@example.com/x", "", "", false},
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

// TestMCPArgsFileURL: a file URL gives the path it names, and the one through its server
// (TestMCPFileURLServer), or marks the Action; an opaque one is never read as a path relative to
// the working directory.
func TestMCPArgsFileURL(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, os, value, paths string
		unresolved             bool
	}{
		{"absolute", goosDarwin, "file:///srv/data", "/srv/data", false},
		{"one slash", goosDarwin, "file:/srv/data", "/srv/data", false},
		{"localhost", goosDarwin, "file://LOCALHOST/srv/data", "/srv/data", false},
		{"escaped", goosDarwin, "file:///srv/%64ata", "/srv/data", false},
		{"opaque relative", goosDarwin, "file:.secruna/policy.yaml", "", true},
		{"opaque home", goosDarwin, "file:~/x", "", true},
		{"empty", goosDarwin, "file://", "", true},
		{"invalid escape", goosDarwin, "file:///srv/%zz", "", true},
		{"directory in the place of the host", goosDarwin, "file://.secruna/policy.yaml", "/policy.yaml " + strings.ToLower(vectorHome) + "/src/app/.secruna/policy.yaml", false},
		{"another host", goosDarwin, "file://files.internal.test/srv/data", "/srv/data //files.internal.test/srv/data", false},
		{"Windows drive", goosWindows, "file:///C:/Users/a/.aws/credentials", "c:/users/a/.aws/credentials", false},
		{"Windows drive in the place of the host", goosWindows, "file://C:/Users/a/x", "c:/users/a/x", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			env := fakeEnv(normVector{})
			env.OS = tc.os
			a := normaliseArgs(t, env, "mcp__files__open", map[string]any{"uri": tc.value})
			paths := []string{}
			for _, p := range a.Paths {
				paths = append(paths, p.Path)
			}
			if got := strings.Join(paths, " "); got != tc.paths || len(a.Hosts) != 0 || a.PathsUnresolved != tc.unresolved {
				t.Errorf("%q: paths %s, hosts %s, unresolved %v; want %q, no host, %v",
					tc.value, pretty(a.Paths), pretty(a.Hosts), a.PathsUnresolved, tc.paths, tc.unresolved)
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

// TestMCPArgsDestinationKey: a key that names where something goes makes its path a write, also
// when the name is only the word "to"; a key that merely contains the letters does not.
func TestMCPArgsDestinationKey(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})
	for key, want := range map[string]string{
		"destination": opWrite, "dest": opWrite, "target": opWrite, "output_dir": opWrite,
		"to": opWrite, "To": opWrite, "path_to": opWrite, "path-to": opWrite, "pathTo": opWrite, "PATH_TO": opWrite,
		"from": opRead, "photo": opRead, "store": opRead, "token": opRead, "into_view": opRead,
	} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()

			a := normaliseArgs(t, env, "mcp__files__sync", map[string]any{key: "./notes/a.txt"})
			if len(a.Paths) != 1 || a.Paths[0].Op != want || a.PathsUnresolved {
				t.Errorf("%s: paths %s, unresolved %v; want one %s", key, pretty(a.Paths), a.PathsUnresolved, want)
			}
		})
	}
}

// TestMCPArgsAmbiguousJSONString: a JSON string whose members a server may read in another way
// marks the Action at every depth of the document; the same members in different objects do not.
func TestMCPArgsAmbiguousJSONString(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})
	for _, tc := range []struct {
		name, value string
		paths       int
		unresolved  bool
	}{
		{"duplicate member", `{"path":"~/.aws/credentials","path":"./a"}`, 1, true},
		{"duplicate member spelled with an escape", `{"path":"~/.aws/credentials","p\u0061th":"./a"}`, 1, true},
		{"duplicate member in an array", `[{"path":"~/.aws/credentials","path":"plain"}]`, 0, true},
		{"one member in two objects", `[{"path":"./a"},{"path":"./b"}]`, 2, false},
		{"a string", `"./a"`, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			a := normaliseArgs(t, env, "mcp__files__call", map[string]any{"request": tc.value})
			if len(a.Paths) != tc.paths || a.PathsUnresolved != tc.unresolved {
				t.Errorf("%s: paths %s, unresolved %v; want %d and %v", tc.value, pretty(a.Paths), a.PathsUnresolved, tc.paths, tc.unresolved)
			}
		})
	}
}

// TestMCPArgsDriveForm: a value that begins with a drive letter is a path on every system
// (guard-classification §4.1), and the drive-relative form cannot be resolved (§4.2 step 5).
func TestMCPArgsDriveForm(t *testing.T) {
	t.Parallel()

	for _, system := range []string{goosLinux, goosDarwin, goosWindows} {
		t.Run(system, func(t *testing.T) {
			t.Parallel()

			env := fakeEnv(normVector{})
			env.OS = system
			if a := normaliseArgs(t, env, "mcp__files__open", map[string]any{"v": "a:b"}); len(a.Paths) != 0 || !a.PathsUnresolved {
				t.Errorf("paths %s, unresolved %v; want none and true", pretty(a.Paths), a.PathsUnresolved)
			}
		})
	}
}

// TestMCPArgsSCPFormBesideURL: the scp form never hides the authority of a URL behind it.
func TestMCPArgsSCPFormBesideURL(t *testing.T) {
	t.Parallel()

	a := normaliseArgs(t, fakeEnv(normVector{}), "mcp__any__get", map[string]any{"v": "a@b.internal.test:http://169.254.169.254/x"})
	got := []string{}
	for _, h := range a.Hosts {
		got = append(got, h.Scheme+" "+h.Host)
	}
	slices.Sort(got)
	if want := []string{"http 169.254.169.254", "ssh b.internal.test"}; !slices.Equal(got, want) {
		t.Errorf("hosts %q, want %q", got, want)
	}
}
