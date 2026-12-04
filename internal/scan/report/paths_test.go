// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
)

func homePaths() PathMap {
	return PathMap{
		Home:   "/tmp/x/home",
		Units:  []UnitRoot{{ID: acmeUnit, Root: "/tmp/x/repo"}},
		Vars:   []VarRoot{{Var: "CODEX_HOME", Root: "/tmp/x/codex"}, {Var: "CLAUDE_CONFIG_DIR", Root: "/tmp/x/home/alt-claude"}},
		System: []string{"/etc/claude-code/managed-mcp.json"},
	}
}

// TestLogicalPath: the logical path of each file location of
// scan-engine §5.3; any other absolute path is refused.
func TestLogicalPath(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"/tmp/x/repo/.github/workflows/review.yml", ".github/workflows/review.yml"},
		{"/tmp/x/repo", "."},
		{"/tmp/x/home/.claude/settings.json", "~/.claude/settings.json"},
		{"/tmp/x/home", "~"},
		{"/tmp/x/home/alt-claude/settings.json", "$CLAUDE_CONFIG_DIR/settings.json"},
		{"/tmp/x/codex/config.toml", "$CODEX_HOME/config.toml"},
		{"/tmp/x/home/./.zshrc", "~/.zshrc"},
		{"/etc/claude-code/managed-mcp.json", "/etc/claude-code/managed-mcp.json"},
		{".mcp.json", ".mcp.json"},
		{"./.mcp.json", ".mcp.json"},
		{"~/.cursor/mcp.json", "~/.cursor/mcp.json"},
		{"$CODEX_HOME/config.toml", "$CODEX_HOME/config.toml"},
		{"/tmp/x/homeless/a", ""},
		{"/tmp/x/other/a.json", ""},
		{"/etc/passwd", ""},
		{"", ""},
	} {
		got, err := homePaths().Logical(tc.in)
		if tc.want == "" {
			if !errors.Is(err, ErrInvalid) {
				t.Errorf("Logical(%q) = %q, %v; want ErrInvalid", tc.in, got, err)
			}

			continue
		}

		if err != nil || got != tc.want {
			t.Errorf("Logical(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
}

// homeFixture is a user and a repository unit under /tmp/x whose files,
// messages and evidence carry host paths, as a producer may hand them over.
func homeFixture() Input {
	in := skeletonInput()
	in.Paths = homePaths()
	in.Run.Roots = []string{"/tmp/x/repo", "/tmp/x/home"}
	in.Run.Host = "/tmp/x/host"
	in.Units[0].Root = "/tmp/x/home"
	in.Units[1].Root = "/tmp/x/repo"
	in.Findings[1].Location.Path = "/tmp/x/home/.zshrc"
	in.Findings[1].Message = "Alias cc in /tmp/x/home/.zshrc runs the client without permission prompts."
	in.Findings[2].Location.Path = "/tmp/x/repo/.claude/settings.json"
	in.Findings[2].Evidence = json.RawMessage(`{"command_redacted":"node /tmp/x/repo/.claude/hooks/check.js"}`)
	in.Diagnostics[0].Path = "/tmp/x/repo/.cursor/mcp.json"
	in.Diagnostics[1].Message = "/tmp/x/home/.claude.json exceeds the size limit"
	in.NotAssessed[0].Path = "/tmp/x/home/.bashrc"
	in.ConfigFiles = []ConfigFile{{Unit: "user", Client: "claude-code", Scope: "user", Path: "/tmp/x/home/.claude/settings.json"}}
	in.ConfigRoots = []ConfigRoot{{Client: "claude-code", Root: "/tmp/x/home/alt-claude", Variable: "CLAUDE_CONFIG_DIR", Active: true}}

	return in
}

// TestHomeFixtureHasNoHostPath: criterion 4. User paths start with ~/ and
// /tmp/x occurs only in run.roots, units[].root and run.host.
func TestHomeFixtureHasNoHostPath(t *testing.T) {
	out := render(t, homeFixture())

	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}

	run := doc["run"].(map[string]any)
	if run["roots"] == nil || run["host"] == nil {
		t.Fatalf("run.roots or run.host missing: %v", run)
	}

	delete(run, "roots")
	delete(run, "host")

	for _, u := range doc["units"].([]any) {
		if u.(map[string]any)["root"] == nil {
			t.Fatalf("units[].root missing: %v", u)
		}

		delete(u.(map[string]any), "root")
	}

	rest, _ := json.Marshal(doc)
	if strings.Contains(string(rest), "/tmp/x") {
		t.Errorf("/tmp/x occurs outside run.roots, units[].root and run.host:\n%s", rest)
	}

	for _, want := range []string{`"path":"~/.zshrc"`, `"path":"~/.bashrc"`, `"~/.claude/settings.json"`, `"root":"$CLAUDE_CONFIG_DIR"`, `"path":".claude/settings.json"`} {
		if !strings.Contains(string(rest), want) {
			t.Errorf("output lacks %s:\n%s", want, rest)
		}
	}
}

// TestStrayAbsolutePathFailsClosed: a path with no logical form is no
// result, and --deterministic drops roots and host.
func TestStrayAbsolutePathFailsClosed(t *testing.T) {
	in := homeFixture()
	in.Findings[0].Location.Path = "/srv/elsewhere/AGENTS.md"

	if _, err := Assemble(in); !errors.Is(err, ErrInvalid) {
		t.Errorf("Assemble with a stray absolute path: %v, want ErrInvalid", err)
	}

	in = homeFixture()
	in.Findings[0].Remediation = "see /tmp/x/home/notes"

	if _, err := Assemble(in); !errors.Is(err, ErrInvalid) {
		t.Errorf("Assemble with a root left in free text: %v, want ErrInvalid", err)
	}

	in = homeFixture()
	in.Run.Deterministic = true

	if out := render(t, in); strings.Contains(string(out), "/tmp/x") {
		t.Errorf("deterministic output carries /tmp/x:\n%s", out)
	}

	in = skeletonInput()
	in.Diagnostics = append(in.Diagnostics, schema.Diagnostic{Code: "parse_error", Class: "warning", Path: "/opt/a.json", Message: "x"})

	if _, err := Assemble(in); !errors.Is(err, ErrInvalid) {
		t.Errorf("Assemble with an absolute diagnostic path and no path map: %v, want ErrInvalid", err)
	}
}

// JSON escaping and Windows separators must not hide host roots.
func TestEscapedHostRoots(t *testing.T) {
	for _, tc := range []struct{ name, root, path string }{
		{"windows", "C:/acme/home", `C:\acme\home\config.json`},
		{"html", "/tmp/R&D<acme>", "/tmp/R&D<acme>/config.json"},
		{"quote", `/tmp/acme"home`, `/tmp/acme"home/config.json`},
		{"backslash", `/tmp/acme\home`, `/tmp/acme\home/config.json`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, field := range []string{"message", "diagnostic", "detail", "evidence", "remediation", "evidence key"} {
				t.Run(field, func(t *testing.T) {
					in := skeletonInput()
					in.Paths.Home = tc.root
					in.Run.OS = "windows"
					f := &in.Findings[0]
					var err error
					switch field {
					case "message":
						f.Message = tc.path
					case "diagnostic":
						in.Diagnostics[0].Message = tc.path
					case "detail":
						in.NotAssessed[0].Detail = tc.path
					case "evidence":
						f.Evidence, err = json.Marshal(map[string]any{"paths": []string{tc.path}, "number": json.Number("9007199254740993")})
					case "remediation":
						f.Remediation = tc.path
					case "evidence key":
						f.Evidence, err = json.Marshal(map[string]string{tc.path: "value"})
					}
					if err != nil {
						t.Fatal(err)
					}
					res, err := Assemble(in)
					if field == "remediation" {
						if !errors.Is(err, ErrInvalid) {
							t.Fatalf("host root in unsanitised text: got %v, want ErrInvalid", err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					out, err := RenderJSON(res)
					if err != nil {
						t.Fatal(err)
					}
					var doc any
					if err := json.Unmarshal(out, &doc); err != nil {
						t.Fatal(err)
					}
					assertNoHostRoot(t, doc, tc.root, tc.path)
					if field == "evidence" && !strings.Contains(string(out), "9007199254740993") {
						t.Error("scrubbing changed the evidence number")
					}
				})
			}
		})
	}
}

func assertNoHostRoot(t *testing.T, v any, roots ...string) {
	t.Helper()
	check := func(s string) {
		for _, root := range roots {
			if strings.Contains(s, root) {
				t.Errorf("host root survived JSON decoding: %q", s)
			}
		}
	}
	switch v := v.(type) {
	case string:
		check(v)
	case map[string]any:
		for k, value := range v {
			check(k)
			assertNoHostRoot(t, value, roots...)
		}
	case []any:
		for _, value := range v {
			assertNoHostRoot(t, value, roots...)
		}
	}
}

func TestHostRootGuardDecodesJSONStringTokens(t *testing.T) {
	pm := PathMap{Home: "/tmp/acme"}
	for _, data := range []string{
		`{"path":"\/tmp\/acme/file"}`,
		`{"nested":[{"\u002ftmp\u002facme/file":true}]}`,
		`{"path":"/tmp/acme/file"`,
	} {
		if !pm.leaks([]byte(data)) {
			t.Errorf("guard accepted escaped host root or invalid JSON: %s", data)
		}
	}
	if pm.leaks([]byte(`{"path":"~/file"}`)) {
		t.Error("guard refused a logical path")
	}
}

func TestMalformedEvidenceFailsClosed(t *testing.T) {
	in := skeletonInput()
	in.Findings[0].Evidence = json.RawMessage(`{"path":"/tmp/acme"`)
	_, err := Assemble(in)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("malformed evidence: got %v, want ErrInvalid", err)
	}
	if strings.Contains(err.Error(), "/tmp/acme") {
		t.Error("error echoed evidence content")
	}
}
