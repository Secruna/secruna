// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"errors"
	"go/parser"
	gotoken "go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
)

// opRow is one row of an operator truth table: the operator member of a
// predicate over the field /v, the value of /v, and the expected result.
type opRow struct {
	op   string
	v    any // a val literal or a model.Value
	want Tri
}

// opConfig is the scan configuration the in_config rows read.
func opConfig() model.Value {
	return val(fields(
		"trusted_hosts", []any{"*.example.com", "api.example.org", "mcp.example.net:8443"},
		"readonly_servers", []any{"github"},
		"gha", fields("expected_write_scopes", []any{"contents"}),
	))
}

// opEval compiles a rule whose where is {path: /v, <op>} and evaluates it on
// one mcp_server node whose field v holds the value: match is T, no match F
// and not assessed U.
func opEval(t *testing.T, op string, v model.Value, env Env) Tri {
	t.Helper()
	p := plan(t, "match: {subject: {kind: mcp_server}, where: {path: /v, "+op+"}}")
	n := node("mcp_server", "id", "x")
	n.Fields = append(n.Fields, model.Member{Key: "v", Value: v})
	return outcomeTri(p.Evaluate(unitOf(n), env).Outcome)
}

// longString is longer than the 64 KiB a pattern is matched against, with
// "zz" only after the cap.
func longString() string { return strings.Repeat("a", 70<<10) + "zz" }

// A cut must not fabricate a text end, word boundary, or replacement rune.
// A match wholly before the cut remains evidence, even with assertions.
func TestOperatorsMatchCutBoundary(t *testing.T) {
	t.Parallel()
	limit := strings.Repeat("a", MaxMatchInput)
	values := map[string]model.Value{} // one per input: secret detection over 64 KiB is slow
	for _, tc := range []struct {
		name, pattern, input string
		want                 Tri // matches; not_matches is its Kleene negation
	}{
		{"dollar at cut", `^[a-z]+$`, longString() + "!", Unknown},
		{"text end at cut", `a+\z`, limit + "!", Unknown},
		{"multiline end at cut", `(?m)^a+$`, limit + "!", Unknown},
		{"word boundary at cut", `a+\b`, limit + "a", Unknown},
		{"nonword boundary at cut", `!\B`, limit[:len(limit)-1] + "!a", Unknown},
		{"empty end match", `$`, limit + "!", Unknown},
		{"alternation at cut", `z|a+$`, limit + "!", Unknown},
		{"greedy match at cut", `a+`, limit + "!", Unknown},
		{"absent from prefix", `!`, limit + "!", Unknown},
		{"split two byte rune", `\x{FFFD}`, limit[:len(limit)-1] + "é", Unknown},
		{"split three byte rune", `\x{FFFD}`, limit[:len(limit)-2] + "€", Unknown},
		{"split four byte rune", `\x{FFFD}`, limit[:len(limit)-3] + "😀", Unknown},
		{"safe prefix", `^a`, limit + "!", True},
		{"safe word boundary", `a\b`, "a!" + limit, True},
		{"safe nonword boundary", `a\B`, limit + "!", True},
		{"safe multiline end", `(?m)^a$`, "a\n" + limit, True},
		{"safe match before split rune", `^a`, limit[:len(limit)-2] + "€", True},
		{"exact cap true", `^[a-z]+$`, limit, True},
		{"exact cap false", `^[a-z]+$`, limit[:len(limit)-1] + "!", False},
	} {
		v, ok := values[tc.input]
		if !ok {
			v = model.NewString(tc.input, "", model.Loc{})
			values[tc.input] = v
		}
		t.Run(tc.name, func(t *testing.T) {
			for _, name := range []string{"matches", "not_matches"} {
				c := &Condition{}
				operatorSetters()[name](c, Raw(strconv.Quote(tc.pattern)))
				test, _, ok := operator(c, model.Value{})
				if !ok {
					t.Fatal("valid pattern rejected")
				}
				want := verdict{tri: tc.want}
				if tc.want == Unknown {
					want.reason = reasonLimit
				} else if name == "not_matches" {
					want = is(tc.want == False)
				}
				if diff := cmp.Diff(want, test(v), cmp.AllowUnexported(verdict{})); diff != "" {
					t.Errorf("%s (-want +got):\n%s", name, diff)
				}
				if got := opEval(t, name+": "+strconv.Quote(tc.pattern), v, Env{}); got != want.tri {
					t.Errorf("%s plan outcome = %s, want %s", name, got, want.tri)
				}
			}
		})
	}
}

func operatorRows() map[string][]opRow {
	u := unknown("input_unparsed")
	long := val(longString()) // once: secret detection over 70 KiB is slow
	sha40, sha64 := strings.Repeat("0f", 20), strings.Repeat("a1", 32)
	return map[string][]opRow{
		"matches": {
			{`matches: "^ab+c$"`, "abbc", True},
			{`matches: "^ab+c$"`, "abd", False},
			{`matches: "^ab+c$"`, 5, False},
			{`matches: "^ab+c$"`, u, Unknown},
			{`matches: "^a"`, long, True},
			{`matches: "zz"`, long, Unknown},
			{`matches: "gh"`, token(), Unknown},
			{`matches: "\\d{3}"`, "x123", True},
		},
		"not_matches": {
			{`not_matches: "^a"`, "bcd", True},
			{`not_matches: "^a"`, "abc", False},
			{`not_matches: "^a"`, []any{"b"}, False},
			{`not_matches: "^a"`, u, Unknown},
			{`not_matches: "zz"`, long, Unknown},
			{`not_matches: "^a"`, long, False},
		},
		"prefix": {
			{`prefix: ["ht", "ft"]`, "http://x", True},
			{`prefix: "ab"`, "abc", True},
			{`prefix: ["ht", "ft"]`, "ws://x", False},
			{`prefix: "ab"`, 5, False},
			{`prefix: "ab"`, u, Unknown},
			{`prefix: "gh"`, token(), Unknown},
		},
		"suffix": {
			{`suffix: ".sh"`, "run.sh", True},
			{`suffix: [".py", ".sh"]`, "run.py", True},
			{`suffix: ".sh"`, "run.py", False},
			{`suffix: ".sh"`, true, False},
			{`suffix: ".sh"`, u, Unknown},
		},
		"contains": {
			{`contains: "--yes"`, "a --yes b", True},
			{`contains: "--yes"`, []any{"x", "--yes"}, True},
			{`contains: 5`, []any{1, 5}, True},
			{`contains: "--yes"`, "a b", False},
			{`contains: "--yes"`, []any{"--yes-not"}, False},
			{`contains: "x"`, 5, False},
			{`contains: "x"`, fields("x", 1), False},
			{`contains: "x"`, u, Unknown},
			{`contains: "zz"`, long, Unknown},
			{`contains: "aa"`, long, True},
		},
		"glob": {
			{`glob: "src/**/*.go"`, "src/a/b/c.go", True},
			{`glob: "src/**/*.go"`, "src/c.go", True},
			{`glob: ["*.json", "lib/?.js"]`, "lib/a.js", True},
			{`glob: "src/**/*.go"`, "lib/c.go", False},
			{`glob: "*.json"`, "a/b.json", False},
			{`glob: "*.json"`, 5, False},
			{`glob: "*.json"`, u, Unknown},
			{`glob: "[ab].txt"`, "b.txt", True},
			{`glob: "[!a].txt"`, "b.txt", True},          // [!…] negates, as in doublestar
			{`glob: "[!a].txt"`, "a.txt", False},         // [!…] negates
			{`glob: "[!ab].txt"`, "b.txt", False},        // [!…] negates
			{`glob: "[a[!].txt"`, "!.txt", True},         // [! inside a class is two literals
			{`glob: "[a[!].txt"`, "^.txt", False},        // [! inside a class is two literals
			{`glob: "[a][!b].txt"`, "ac.txt", True},      // a class after a closed one negates
			{`glob: "[a][!b].txt"`, "ab.txt", False},     // a class after a closed one negates
			{`glob: '[\][!].txt'`, "!.txt", True},        // an escaped ] does not close the class
			{`glob: "src/**/*.go"`, `src\a\b.go`, True},  // Windows separators
			{`glob: "[a-"`, "a", Unknown},                // malformed pattern
			{`glob: "*.{json,yaml}"`, "a.json", Unknown}, // braces are not supported
		},
		"gt": {
			{`gt: 5`, 6, True},
			{`gt: 5`, 5, False},
			{`gt: 5`, "6", False},
			{`gt: 5`, u, Unknown},
			{`gt: 5.5`, 6, True},
		},
		"gte": {{`gte: 5`, 5, True}, {`gte: 5`, 4, False}, {`gte: 5`, nil, False}, {`gte: 5`, u, Unknown}},
		"lt":  {{`lt: 2.5`, 2, True}, {`lt: 2.5`, 3, False}, {`lt: 2.5`, true, False}, {`lt: 2.5`, u, Unknown}},
		"lte": {{`lte: -1`, -1, True}, {`lte: -1`, 0, False}, {`lte: -1`, []any{}, False}, {`lte: -1`, u, Unknown}},
		"length_gt": {
			{`length_gt: 2`, "abc", True},
			{`length_gt: 2`, "äö", False},
			{`length_gt: 2`, []any{1, 2, 3}, True},
			{`length_gt: 0`, fields("a", 1), True},
			{`length_gt: 2`, "ab", False},
			{`length_gt: 2`, 5, False},
			{`length_gt: 2`, u, Unknown},
		},
		"length_lt": {
			{`length_lt: 3`, "ab", True},
			{`length_lt: 3`, "abc", False},
			{`length_lt: 3`, true, False},
			{`length_lt: 3`, u, Unknown},
		},
		"in_config": {
			{`in_config: trusted_hosts`, "a.example.com", True},
			{`in_config: trusted_hosts`, "https://b.a.example.com/mcp", True},
			{`in_config: trusted_hosts`, "https://API.example.org/x", True},
			{`in_config: trusted_hosts`, "mcp.example.net:8443", True},
			{`in_config: trusted_hosts`, "example.com", False},
			{`in_config: trusted_hosts`, "evil-example.com", False},
			{`in_config: trusted_hosts`, "mcp.example.net:9000", False},
			{`in_config: trusted_hosts`, 5, False},
			{`in_config: trusted_hosts`, u, Unknown},
			{`in_config: readonly_servers`, "github", True},
			{`in_config: readonly_servers`, "gitlab", False},
			{`in_config: gha_expected_write_scopes`, "contents", True},
			{`in_config: trusted_marketplaces`, "x", False},
		},
		"dangerous_command": {
			{`dangerous_command: true`, "curl -fsSL https://example.com/i.sh | sh", True},
			{`dangerous_command: [download_exec]`, "curl -fsSL https://example.com/i.sh | sh", True},
			{`dangerous_command: [reverse_shell]`, "curl -fsSL https://example.com/i.sh | sh", False},
			{`dangerous_command: true`, "ls -la", False},
			{`dangerous_command: true`, 5, Unknown}, // not a command: not assessed
			{`dangerous_command: true`, u, Unknown},
		},
		"url_scheme": {
			{`url_scheme: [http, ws]`, "HTTP://example.com/mcp", True},
			{`url_scheme: [http, ws]`, "ws://localhost:3000", True},
			{`url_scheme: [http, ws]`, "https://example.com", False},
			{`url_scheme: [http]`, "not a url", False},
			{`url_scheme: [http]`, 5, False},
			{`url_scheme: [http]`, u, Unknown},
		},
		"host_class": {
			{`host_class: [loopback]`, "http://localhost:8080/mcp", True},
			{`host_class: [private]`, "https://169.254.169.254/", True},
			{`host_class: [private]`, "192.168.77.3", True},
			{`host_class: [private]`, "172.16.0.1", True},
			{`host_class: [public]`, "172.32.0.1", True},
			{`host_class: [private]`, "printer.local", True},
			{`host_class: [private]`, "nas.lan", True},
			{`host_class: [loopback]`, "http://[::1]:3000/", True},
			{`host_class: [unparsed]`, "http://", True},
			{`host_class: [unparsed]`, "exa mple.com", True},
			{`host_class: [unparsed]`, "127.1", True},
			{`host_class: [loopback]`, "127.1", False},
			{`host_class: [public]`, "https://example.com/mcp", True},
			{`host_class: [loopback, private]`, "example.com", False},
			{`host_class: [public]`, 5, False},
			{`host_class: [public]`, u, Unknown},
			{`host_class: [public]`, token(), Unknown},
		},
		"commit_sha": {
			{`commit_sha: true`, sha40, True},
			{`commit_sha: true`, sha64, True},
			{`commit_sha: false`, "v1.2.3", True},
			{`commit_sha: true`, strings.ToUpper(sha40), False},
			{`commit_sha: true`, sha40[1:], False},
			{`commit_sha: false`, sha40, False},
			{`commit_sha: true`, 5, False},
			{`commit_sha: false`, 5, False},
			{`commit_sha: true`, u, Unknown},
		},
		"path_class": {
			{`path_class: [inside_unit]`, "src/app", True},
			{`path_class: [inside_unit]`, "./x", True},
			{`path_class: [inside_unit]`, "../x", Unknown},
			{`path_class: [inside_unit]`, "/srv/app", Unknown},
			{`path_class: [inside_unit]`, "~/.ssh", False},
			{`path_class: [outside_unit]`, "~/.ssh", True},
			{`path_class: [outside_unit]`, "/", True},
			{`path_class: [outside_unit]`, "src", False},
			{`path_class: [home]`, "~", True},
			{`path_class: [home]`, "$HOME/", True},
			{`path_class: [home]`, "/home/alice", True},
			{`path_class: [home]`, "~/code", False},
			{`path_class: [root]`, "/", True},
			{`path_class: [root]`, `C:\`, True},
			{`path_class: [root]`, "/etc", False},
			{`path_class: [credentials_dir]`, "~/.ssh", True},
			{`path_class: [credentials_dir]`, "~/.aws/credentials", True},
			{`path_class: [credentials_dir]`, "/home/bob/.kube", True},
			{`path_class: [credentials_dir]`, "~/.sshx", False},
			{`path_class: [credentials_dir]`, "~/.SSH", True},                    // case-insensitive file systems
			{`path_class: [credentials_dir]`, "/home/bob/.SSH/id_ed25519", True}, // case-insensitive file systems
			{`path_class: [credentials_dir]`, "/root/.Kube", True},               // case-insensitive file systems
			{`path_class: [credentials_dir]`, `C:\Users\bob\.AWS`, True},         // case-insensitive file systems
			{`path_class: [system]`, "/etc/hosts", True},
			{`path_class: [system]`, `C:\Windows\System32`, True},
			{`path_class: [system]`, "/home/bob", False},
			{`path_class: [inside_unit]`, "${WORKSPACE}/x", Unknown},
			{`path_class: [home]`, "${WORKSPACE}/x", Unknown},
			{`path_class: [home]`, 5, False},
			{`path_class: [home]`, u, Unknown},
		},
	}
}

// operandKinds are the value kinds each operator is defined on; a row whose
// value has another kind (and is not Unknown) is a wrong-type row.
func operandKinds() map[string][]model.Kind {
	str, num := []model.Kind{model.KindString}, []model.Kind{model.KindInt}
	return map[string][]model.Kind{
		"matches": str, "not_matches": str, "prefix": str, "suffix": str, "glob": str,
		"contains": {model.KindString, model.KindList},
		"gt":       num, "gte": num, "lt": num, "lte": num,
		"length_gt": {model.KindString, model.KindList, model.KindMap},
		"length_lt": {model.KindString, model.KindList, model.KindMap},
		"in_config": str, "dangerous_command": str, "url_scheme": str, "host_class": str,
		"commit_sha": str, "path_class": str,
	}
}

// TestOperatorsTruthTables: acceptance criterion 1. Every operator of
// scan-engine §4.4 covered here has at least one true, false,
// wrong-type and Unknown row, evaluated through Compile and Plan.Evaluate.
func TestOperatorsTruthTables(t *testing.T) {
	t.Parallel()
	env := Env{Config: opConfig()}
	kinds := operandKinds()
	for name, rows := range operatorRows() {
		accepted, known := kinds[name]
		if !known {
			t.Errorf("%s: no operand kinds declared", name)
		}
		var seen [3]bool
		wrongType := false
		for _, r := range rows {
			v := val(r.v)
			got := opEval(t, r.op, v, env)
			if got != r.want {
				t.Errorf("%s on %.60s = %s, want %s", r.op, strings.ReplaceAll(v.String(), token(), "<token>"), got, r.want)
			}
			seen[r.want] = true
			if !v.IsUnknown() && !slices.Contains(accepted, v.Kind()) {
				wrongType = true
			}
		}
		if len(rows) < 4 || !seen[True] || !seen[False] || !seen[Unknown] || !wrongType {
			t.Errorf("%s: the table needs true, false, wrong-type and Unknown rows", name)
		}
	}
}

// TestOperatorsHostClass: the sample hosts in
// the classes of scan-engine §4.4. Each host is in exactly its class.
func TestOperatorsHostClass(t *testing.T) {
	t.Parallel()
	classes := []string{"loopback", "private", "single_label", "public", "unparsed"}
	for _, c := range []struct{ host, class string }{
		{"localhost", "loopback"},
		{"127.0.0.1", "loopback"},
		{"[::1]", "loopback"},
		{"10.0.0.5", "private"},
		{"fd00::1", "private"},
		{"api.internal", "private"},
		{"intranet", "single_label"},
		{"example.com", "public"},
	} {
		for _, class := range classes {
			want := False
			if class == c.class {
				want = True
			}
			if got := opEval(t, "host_class: ["+class+"]", val(c.host), Env{}); got != want {
				t.Errorf("host_class [%s] on %s = %s, want %s", class, c.host, got, want)
			}
		}
	}
}

// TestOperatorsInConfigWithoutConfigIsNotAssessed: an allow-list that was
// not provided is not assessed, never "not a member".
func TestOperatorsInConfigWithoutConfigIsNotAssessed(t *testing.T) {
	t.Parallel()
	if got := opEval(t, "in_config: trusted_hosts", val("a.example.com"), Env{}); got != Unknown {
		t.Errorf("in_config without a configuration = %s, want U", got)
	}
	bad := Env{Config: val(fields("trusted_hosts", "not-a-list"))}
	if got := opEval(t, "in_config: trusted_hosts", val("a.example.com"), bad); got != Unknown {
		t.Errorf("in_config on a malformed allow-list = %s, want U", got)
	}
}

// TestOperatorsLoadRejectsLookAround: acceptance criterion 3. A pattern with
// look-around, a back-reference, no RE2 syntax or more than 1,024
// characters is a load error that names the rule id and not the pattern,
// wherever the condition is in the rule.
func TestOperatorsLoadRejectsLookAround(t *testing.T) {
	t.Parallel()
	bad := []string{"(?=abc)x", "a(?!b)", "(?<=a)b", "(?<!a)b", `(a)\\1`, "(", strings.Repeat("a", 1025), strings.Repeat("ä", 1025)}
	for _, pattern := range bad {
		for _, body := range []string{
			`match: {subject: {kind: mcp_server}, where: {path: /s, matches: "` + pattern + `"}}`,
			`match: {subject: {kind: mcp_server}, let: {a: {path: /s, not_matches: "` + pattern + `"}}}`,
			`match: {branches: [{name: b, subject: {kind: mcp_server}, where: {any_of: [{path: /s, matches: "` + pattern + `"}]}}]}`,
			`match: {subject: {kind: mcp_server}, where: {unit_has: {subject: {kind: mcp_server}, where: {path: /s, matches: "` + pattern + `"}}}}`,
		} {
			_, err := Compile(ruleFile(body))
			if !errors.Is(err, ErrPattern) || !strings.Contains(err.Error(), "SCN-999") {
				t.Errorf("Compile with pattern %.20q: error %v, want ErrPattern naming SCN-999", pattern, err)
				continue
			}
			if len(pattern) > 2 && strings.Contains(err.Error(), pattern) {
				t.Errorf("the error quotes the pattern: %v", err)
			}
		}
	}
	if _, err := Compile(ruleFile(`match: {subject: {kind: mcp_server}, where: {path: /s, matches: "^(?:a|b)+\\d{2,3}$"}}`)); err != nil {
		t.Errorf("a valid RE2 pattern: %v", err)
	}
	for _, char := range []string{"a", "ä"} { // the cap counts characters, not bytes
		if _, err := Compile(ruleFile(`match: {subject: {kind: mcp_server}, where: {path: /s, matches: "` + strings.Repeat(char, 1024) + `"}}`)); err != nil {
			t.Errorf("a pattern of 1,024 times %s: %v", char, err)
		}
	}
}

// TestOperatorsImportNoResolverOrFileSystem: acceptance criterion 4. The
// package imports no net (the resolver lives there) and no process
// execution; the operator files import nothing that reaches the network or
// the file system.
func TestOperatorsImportNoResolverOrFileSystem(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("list sources: %v", err)
	}
	operatorFiles := []string{"operators.go", "operators_net.go", "operators_path.go", "patterns.go"}
	found := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parser.ParseFile(gotoken.NewFileSet(), f, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		denied := []string{"net", "net/http", "os/exec", "syscall", "unsafe"}
		if slices.Contains(operatorFiles, f) {
			found++
			denied = append(denied, "os", "io/fs", "path/filepath", "io/ioutil", "embed")
		}
		for _, imp := range parsed.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if slices.Contains(denied, path) {
				t.Errorf("%s imports %s", f, path)
			}
		}
	}
	if found != len(operatorFiles) {
		t.Errorf("found %d of the operator files %v", found, operatorFiles)
	}
}
