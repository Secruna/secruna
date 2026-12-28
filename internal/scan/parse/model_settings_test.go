// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/model"
)

var update = flag.Bool("update", false, "rewrite the golden files of testdata/model_settings") //nolint:gochecknoglobals // test flag

// modelGoldenDir holds one expected-model file per fixture of this test.
const modelGoldenDir = "testdata/model_settings"

// synthesisedIndex returns the Tracked function of a binary index written by
// the gitindex fixture helper (scan-engine §13.1 rule 2).
func synthesisedIndex(t *testing.T, tracked ...string) func(string) gitindex.Tracked {
	t.Helper()
	files, err := gitindex.Synthesize(gitindex.Spec{Tracked: tracked})
	if err != nil {
		t.Fatalf("synthesize index: %v", err)
	}
	ix := gitindex.Parse(context.Background(), files.Index, gitindex.SHA1)
	if ix.State != gitindex.StateRead {
		t.Fatalf("synthesised index state %s", ix.State)
	}
	return ix.Tracked
}

func mustCodeowners(t *testing.T, rules string) *Codeowners {
	t.Helper()
	co, ok := ReadCodeowners([]byte(rules))
	if !ok {
		t.Fatal("ReadCodeowners refused the fixture")
	}
	return co
}

// repoFixture is the multi-client repository fixture: one unit with
// configuration of Claude Code, Cursor, Codex, VS Code and the Copilot
// runtime, a CODEOWNERS file and a synthesised index.
func repoFixture(t *testing.T) UnitInput {
	t.Helper()
	settings := func(p, client, format, data string, size int64) FileInput {
		return FileInput{Path: p, Client: client, Scope: model.ScopeProject, Format: format, Size: size, Settings: true, Data: []byte(data)}
	}
	other := func(p, client, format string, size int64, parsed bool) FileInput {
		return FileInput{Path: p, Client: client, Scope: model.ScopeProject, Format: format, Size: size, Parsed: parsed}
	}
	mcp := other(".mcp.json", "claude-code", "json", 120, true)
	mcp.AlsoReadBy = []string{"copilot"}
	copilot := settings(".github/copilot/settings.json", "copilot", "json", `{"model": "default"}`, 20)
	copilot.Symlink = "inside"
	return UnitInput{
		ID: "github.com/acme/app", Kind: "repository", OS: "linux", Mode: "local", Environment: "workstation",
		Tracked: synthesisedIndex(t,
			".claude/settings.json", ".mcp.json", ".cursor/cli.json", ".codex/config.toml",
			"AGENTS.md", "CODEOWNERS", "config/.claude.json"),
		CodeownersFile: "CODEOWNERS",
		Codeowners:     mustCodeowners(t, "* @acme/devs\n/.claude/ @acme/security\n/.cursor/\n"),
		Files: []FileInput{
			settings(".claude/settings.json", "claude-code", "json",
				`{"permissions": {"defaultMode": "default", "allow": ["Bash(npm test)"]}}`, 72),
			mcp,
			settings(".cursor/cli.json", "cursor", "json", `{"permissions": {"allow": ["Shell(ls)"], "deny": []}}`, 52),
			settings(".codex/config.toml", "codex", "toml",
				"approval_policy = \"on-request\"\n\n[sandbox_workspace_write]\nnetwork_access = false\n", 80),
			settings(".vscode/settings.json", "vscode", "jsonc", `{"chat.tools.autoApprove": false}`, 33),
			copilot,
			other("AGENTS.md", "codex", "markdown", 300, true),
			other("CODEOWNERS", "github-actions", "line", 60, true),
			other("config/.claude.json", "cross-tool", "name", 0, false),
		},
	}
}

// userFixture is the multi-client user unit: user and managed settings of
// Claude Code and Codex, a Codex profile file and Cursor's privacy-restricted
// cli-config.json.
func userFixture() UnitInput {
	f := func(p, client string, scope model.Scope, format, data string, size int64) FileInput {
		return FileInput{Path: p, Client: client, Scope: scope, Format: format, Size: size, Settings: true, Data: []byte(data)}
	}
	cli := f("~/.cursor/cli-config.json", "cursor", model.ScopeUser, "json",
		`{"version": 1, "permissions": {"allow": ["Shell(ls)"], "deny": []}, "authInfo": {"email": "alice@example.com"}, "approvalMode": "allowlist"}`, 140)
	cli.Keys = []string{"version", "permissions", "approvalMode", "sandbox"}
	return UnitInput{
		ID: "user", Kind: "user", OS: "darwin", Mode: "local", Environment: "ci",
		Files: []FileInput{
			f("~/.claude/settings.json", "claude-code", model.ScopeUser, "json", `{"model": "opus"}`, 17),
			f("/Library/Application Support/ClaudeCode/managed-settings.json", "claude-code", model.ScopeManaged, "json",
				`{"permissions": {"disableBypassPermissionsMode": "disable"}}`, 58),
			f("~/.codex/config.toml", "codex", model.ScopeUser, "toml", "model = \"o3\"\n", 13),
			f("~/.codex/review.config.toml", "codex", model.ScopeUser, "toml", "approval_policy = \"never\"\n", 26),
			f("/etc/codex/requirements.toml", "codex", model.ScopeManaged, "toml", "allowed_approval_policies = [\"on-request\"]\n", 43),
			cli,
		},
	}
}

// TestModelUnitGolden compares the nodes of every fixture with its expected
// model (acceptance criteria 1 to 5 as one golden record).
func TestModelUnitGolden(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		in   func(*testing.T) UnitInput
	}{
		{"repo-multi-client", repoFixture},
		{"user-multi-client", func(*testing.T) UnitInput { return userFixture() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := renderProduced(t, ModelUnit(context.Background(), tc.in(t)))
			file := filepath.Join(modelGoldenDir, tc.name+".json")
			if *update {
				var out bytes.Buffer
				if err := json.Indent(&out, got, "", "  "); err != nil {
					t.Fatalf("indent model: %v", err)
				}
				out.WriteByte('\n')
				if err := os.WriteFile(file, out.Bytes(), 0o600); err != nil {
					t.Fatalf("write golden: %v", err)
				}
				return
			}
			want, err := os.ReadFile(file)
			if err != nil {
				t.Fatalf("read expected: %v", err)
			}
			if !reflect.DeepEqual(decodeAny(t, got), decodeAny(t, want)) {
				t.Errorf("model differs from %s.json\n got: %s", tc.name, got)
			}
		})
	}
}

func nodesOfKind(p Produced, kind string) []model.Node {
	var out []model.Node
	for _, n := range p.Nodes {
		if n.Kind == kind {
			out = append(out, n)
		}
	}
	return out
}

func nodeFor(t *testing.T, p Produced, kind, file string) model.Node {
	t.Helper()
	for _, n := range nodesOfKind(p, kind) {
		if n.File == file {
			return n
		}
	}
	t.Fatalf("no %s node for %q", kind, file)
	return model.Node{}
}

// field returns the value of a top-level field of n, Unknown included.
func field(t *testing.T, n model.Node, key string) model.Value {
	t.Helper()
	for _, m := range n.Root().Members() {
		if m.Key == key {
			return m.Value
		}
	}
	t.Fatalf("%s node has no field %s", n.Kind, key)
	return model.Value{}
}

func stringItems(t *testing.T, v model.Value) []string {
	t.Helper()
	out := []string{}
	for _, it := range v.Items() {
		s, ok := it.Str()
		if !ok {
			t.Fatalf("list item %v is not a string", it)
		}
		out = append(out, s)
	}
	return out
}

// TestModelClientConfigPaths: one client node per detected client, with its
// configuration paths (acceptance criterion 1).
func TestModelClientConfigPaths(t *testing.T) {
	t.Parallel()
	p := ModelUnit(context.Background(), repoFixture(t))
	got := map[string][]string{}
	var order []string
	for _, n := range nodesOfKind(p, KindClient) {
		order = append(order, n.Client)
		got[n.Client] = stringItems(t, resolveOne(t, n, "/config_paths"))
	}
	want := map[string][]string{
		"claude-code": {".claude/settings.json", ".mcp.json"},
		"codex":       {".codex/config.toml", "AGENTS.md"},
		"copilot":     {".github/copilot/settings.json"},
		"cursor":      {".cursor/cli.json"},
		"vscode":      {".vscode/settings.json"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("config_paths = %v, want %v", got, want)
	}
	if !reflect.DeepEqual(order, []string{"claude-code", "codex", "copilot", "cursor", "vscode"}) {
		t.Errorf("client order %v", order)
	}
	for _, n := range nodesOfKind(p, KindClient) {
		if v := field(t, n, "version"); !v.IsUnknown() {
			t.Errorf("%s version = %v, want Unknown", n.Client, v)
		}
	}
}

// TestModelFileCodeownersOwned: codeowners_owned follows the last matching
// line, is false under a line without owners and Unknown without a
// CODEOWNERS file (acceptance criterion 2).
func TestModelFileCodeownersOwned(t *testing.T) {
	t.Parallel()
	p := ModelUnit(context.Background(), repoFixture(t))
	for file, want := range map[string]bool{".claude/settings.json": true, ".cursor/cli.json": false, ".mcp.json": true} {
		v := resolveOne(t, nodeFor(t, p, KindFile, file), "/codeowners_owned")
		if b, ok := v.Bool(); !ok || b != want {
			t.Errorf("%s codeowners_owned = %v, want %v", file, v, want)
		}
	}
	in := repoFixture(t)
	in.CodeownersFile, in.Codeowners = "", nil
	p = ModelUnit(context.Background(), in)
	if v := field(t, nodeFor(t, p, KindFile, ".claude/settings.json"), "codeowners_owned"); !v.IsUnknown() {
		t.Errorf("without CODEOWNERS codeowners_owned = %v, want Unknown", v)
	}
	in.CodeownersFile = "CODEOWNERS" // present but not readable
	p = ModelUnit(context.Background(), in)
	if v := field(t, nodeFor(t, p, KindFile, ".claude/settings.json"), "codeowners_owned"); !v.IsUnknown() {
		t.Errorf("with an unreadable CODEOWNERS codeowners_owned = %v, want Unknown", v)
	}
}

// TestModelSettingsCodexProfile: review.config.toml yields profile review;
// config.toml yields profile null (acceptance criterion 3).
func TestModelSettingsCodexProfile(t *testing.T) {
	t.Parallel()
	p := ModelUnit(context.Background(), userFixture())
	v := resolveOne(t, nodeFor(t, p, KindSettings, "~/.codex/review.config.toml"), "/profile")
	if s, ok := v.Str(); !ok || s != "review" {
		t.Errorf("profile = %v, want review", v)
	}
	v = resolveOne(t, nodeFor(t, p, KindSettings, "~/.codex/config.toml"), "/profile")
	if v.Kind() != model.KindNull {
		t.Errorf("config.toml profile = %v, want null", v)
	}
}

// TestModelGitTracked: git_tracked is true, false or Unknown per file from
// the synthesised index; Unknown without an index, with an unreadable index
// and for user and managed files (acceptance criterion 4).
func TestModelGitTracked(t *testing.T) {
	t.Parallel()
	check := func(p Produced, kind, file, want string) {
		t.Helper()
		if got := nodeFor(t, p, kind, file).GitTracked.String(); got != want {
			t.Errorf("%s %s git_tracked = %s, want %s", kind, file, got, want)
		}
	}
	p := ModelUnit(context.Background(), repoFixture(t))
	for _, kind := range []string{KindFile, KindSettings} {
		check(p, kind, ".claude/settings.json", "true")
		check(p, kind, ".vscode/settings.json", "false")
	}
	check(p, KindFile, "config/.claude.json", "true")

	in := repoFixture(t)
	in.Tracked = nil
	check(ModelUnit(context.Background(), in), KindFile, ".claude/settings.json", "<unknown:git_index_unavailable>")
	in.Tracked = gitindex.Parse(context.Background(), []byte("not an index"), gitindex.SHA1).Tracked
	check(ModelUnit(context.Background(), in), KindSettings, ".claude/settings.json", "<unknown:git_index_unavailable>")

	u := userFixture()
	u.Tracked = synthesisedIndex(t, "~/.claude/settings.json")
	check(ModelUnit(context.Background(), u), KindFile, "~/.claude/settings.json", "<unknown:not_in_repository>")
}

// TestModelSettingsPrivacyKeptKeys: the settings node of a privacy-restricted
// file holds only the kept keys, and the discarded value appears nowhere in
// the model (acceptance criterion 5).
func TestModelSettingsPrivacyKeptKeys(t *testing.T) {
	t.Parallel()
	p := ModelUnit(context.Background(), userFixture())
	n := nodeFor(t, p, KindSettings, "~/.cursor/cli-config.json")
	if !n.PrivacyRestricted {
		t.Error("settings node is not privacy_restricted")
	}
	doc := resolveOne(t, n, "/doc")
	var keys []string
	for _, m := range doc.Members() {
		keys = append(keys, m.Key)
	}
	if !reflect.DeepEqual(keys, []string{"version", "permissions", "approvalMode"}) {
		t.Errorf("doc keys = %v", keys)
	}
	rendered := renderProduced(t, p)
	for _, leak := range []string{"authInfo", "alice@example.com"} {
		if bytes.Contains(rendered, []byte(leak)) {
			t.Errorf("model contains %q", leak)
		}
	}
}

// TestModelSettingsPrivacyTOML covers kept-key filtering before TOML values
// enter the model, including whole tables, arrays and literal dotted names.
func TestModelSettingsPrivacyTOML(t *testing.T) {
	t.Parallel()
	const data = `discarded = "private-marker"
version = 1
"literal.key" = true
permissions.allow = ["read"]
[limits]
count = 2
[[rules]]
enabled = false
`
	for _, tc := range []struct {
		name string
		keys []string
		want string
	}{
		{
			"restricted",
			[]string{"rules", "limits", "permissions", "literal.key", "version", "version", "missing"},
			`{"version":1,"literal.key":true,"permissions":{"allow":["read"]},"limits":{"count":2},"rules":[{"enabled":false}]}`,
		},
		{"no matches", []string{"missing"}, `{}`},
		{"nested key is not top level", []string{"permissions.allow"}, `{}`},
		{
			"unrestricted", nil,
			`{"discarded":"private-marker","version":1,"literal.key":true,"permissions":{"allow":["read"]},"limits":{"count":2},"rules":[{"enabled":false}]}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := FileInput{Path: "config.toml", Client: "codex", Format: "toml", Settings: true, Keys: tc.keys, Data: []byte(data)}
			p := ModelUnit(context.Background(), UnitInput{ID: "user", Kind: "user", Files: []FileInput{f}})
			if len(p.Diagnostics) != 0 || len(p.Unparsed) != 0 {
				t.Fatalf("unexpected parse failure: %v, %v", p.Diagnostics, p.Unparsed)
			}
			n := nodeFor(t, p, KindSettings, f.Path)
			if n.PrivacyRestricted != (len(tc.keys) > 0) {
				t.Error("incorrect privacy_restricted flag")
			}
			doc := resolveOne(t, n, "/doc")
			got, err := doc.MarshalJSON()
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(decodeAny(t, []byte(tc.want)), decodeAny(t, got)); diff != "" {
				t.Errorf("doc mismatch (-want +got):\n%s", diff)
			}
			if len(tc.keys) > 0 && bytes.Contains(renderProduced(t, p), []byte("private-marker")) {
				t.Error("discarded value leaked into model")
			}
			if tc.name == "restricted" {
				var keys []string
				for _, m := range doc.Members() {
					keys = append(keys, m.Key)
				}
				if diff := cmp.Diff([]string{"version", "literal.key", "permissions", "limits", "rules"}, keys); diff != "" {
					t.Errorf("source order mismatch (-want +got):\n%s", diff)
				}
				if got := resolveOne(t, n, "/doc/limits/count").Loc(); got != (model.Loc{Line: 6, Col: 1}) {
					t.Errorf("kept value location = %v", got)
				}
			}
		})
	}
}

func TestModelSettingsPrivacyTOMLUnparsed(t *testing.T) {
	t.Parallel()
	f := FileInput{
		Path: "config.toml", Client: "codex", Format: "toml", Settings: true,
		Keys: []string{"version"}, Data: []byte("version = 1\ndiscarded = [\n"),
	}
	p := ModelUnit(context.Background(), UnitInput{ID: "user", Kind: "user", Files: []FileInput{f}})
	if len(nodesOfKind(p, KindSettings)) != 0 {
		t.Error("malformed restricted TOML produced settings")
	}
	if got := resolveOne(t, nodeFor(t, p, KindFile, f.Path), "/parsed"); got.String() != "false" {
		t.Errorf("parsed = %v, want false", got)
	}
	if diff := cmp.Diff([]Unparsed{{Unit: "user", Path: f.Path, Kinds: []string{KindSettings}}}, p.Unparsed); diff != "" {
		t.Errorf("unparsed mismatch (-want +got):\n%s", diff)
	}
	if len(p.Diagnostics) != 1 || p.Diagnostics[0].Code != CodeParseError {
		t.Errorf("diagnostics = %v, want one parse_error", p.Diagnostics)
	}
}

// TestModelSettingsUnparsed: a settings file that does not parse yields no
// settings node, parsed false, its diagnostic and an Unparsed record; a
// managed Claude Code file that does not parse makes managed_disable_present
// Unknown (fail closed).
func TestModelSettingsUnparsed(t *testing.T) {
	t.Parallel()
	u := userFixture()
	u.Files[1].Data = []byte(`{"permissions": {`)
	p := ModelUnit(context.Background(), u)
	managed := "/Library/Application Support/ClaudeCode/managed-settings.json"
	for _, n := range nodesOfKind(p, KindSettings) {
		if n.File == managed {
			t.Error("settings node produced for an unparsable file")
		}
	}
	if v := resolveOne(t, nodeFor(t, p, KindFile, managed), "/parsed"); v.String() != "false" {
		t.Errorf("parsed = %v, want false", v)
	}
	want := []Unparsed{{Unit: "user", Path: managed, Kinds: []string{KindSettings}}}
	if !reflect.DeepEqual(p.Unparsed, want) {
		t.Errorf("unparsed = %v, want %v", p.Unparsed, want)
	}
	if len(p.Diagnostics) != 1 || p.Diagnostics[0].Code != CodeParseError {
		t.Errorf("diagnostics = %v, want one parse_error", p.Diagnostics)
	}
	var claude model.Node
	for _, n := range nodesOfKind(p, KindClient) {
		if n.Client == "claude-code" {
			claude = n
		}
	}
	if v := field(t, claude, "managed_disable_present"); !v.IsUnknown() {
		t.Errorf("managed_disable_present = %v, want Unknown", v)
	}
}

// TestModelSettingsFormat: only the json, jsonc and toml formats have a
// settings parser. A settings file of any other format is not guessed to be
// JSON: it yields no settings node, parsed false, a parse_error and an
// Unparsed record, with and without an allow-list.
func TestModelSettingsFormat(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		format, data string
		keys         []string
		parsed       bool
	}{
		{"json", `{"version": 1}`, nil, true},
		{"jsonc", `{"version": 1}`, nil, true},
		{"toml", "version = 1\n", nil, true},
		{"yaml", `{"version": 1}`, nil, false},
		{"yaml", `{"version": 1}`, []string{"version"}, false},
		{"TOML", "version = 1\n", nil, false},
		{"", `{"version": 1}`, nil, false},
	} {
		t.Run(tc.format, func(t *testing.T) {
			t.Parallel()
			f := FileInput{Path: "settings", Client: "codex", Format: tc.format, Settings: true, Keys: tc.keys, Data: []byte(tc.data)}
			p := ModelUnit(context.Background(), UnitInput{ID: "user", Kind: "user", Files: []FileInput{f}})
			if got := len(nodesOfKind(p, KindSettings)) == 1; got != tc.parsed {
				t.Errorf("settings node produced = %v, want %v", got, tc.parsed)
			}
			if got, _ := resolveOne(t, nodeFor(t, p, KindFile, f.Path), "/parsed").Bool(); got != tc.parsed {
				t.Errorf("parsed = %v, want %v", got, tc.parsed)
			}
			if tc.parsed {
				return
			}
			if diff := cmp.Diff([]Unparsed{{Unit: "user", Path: f.Path, Kinds: []string{KindSettings}}}, p.Unparsed); diff != "" {
				t.Errorf("unparsed mismatch (-want +got):\n%s", diff)
			}
			if len(p.Diagnostics) != 1 || p.Diagnostics[0].Code != CodeParseError {
				t.Errorf("diagnostics = %v, want one parse_error", p.Diagnostics)
			}
		})
	}
}

// TestModelSettingsHostileInput: content that is empty, cut short, too deep,
// not text or not an object at the root never yields a settings node, with
// and without an allow-list. The file is parsed false, with an Unparsed
// record and a diagnostic, so it is never read as empty settings.
func TestModelSettingsHostileInput(t *testing.T) {
	t.Parallel()
	const depth = 100_000
	for _, tc := range []struct{ name, format, data string }{
		{"empty", "json", ""},
		{"comment only", "jsonc", "// nothing\n"},
		{"cut short", "json", `{"version": 1, "permissions": {`},
		{"null root", "json", "null"},
		{"list root", "json", `[{"version": 1}]`},
		{"string root", "jsonc", `"version"`},
		{"trailing document", "json", `{"version": 1} {"version": 2}`},
		{"deep lists", "json", `{"version": ` + strings.Repeat("[", depth) + strings.Repeat("]", depth) + "}"},
		{"deep objects", "jsonc", strings.Repeat(`{"version":`, depth) + "1" + strings.Repeat("}", depth)},
		{"binary", "json", "\x00\x01\xff"},
		{"cut short", "toml", "version = 1\n[permissions\n"},
		{"duplicate key", "toml", "version = 1\nversion = 2\n"},
		{"deep lists", "toml", "version = " + strings.Repeat("[", depth) + strings.Repeat("]", depth) + "\n"},
		{"binary", "toml", "\x00\x01\xff"},
	} {
		for _, keys := range [][]string{nil, {"version"}} {
			t.Run(fmt.Sprintf("%s/%s/keys=%d", tc.format, tc.name, len(keys)), func(t *testing.T) {
				t.Parallel()
				f := FileInput{Path: "settings", Client: "codex", Format: tc.format, Settings: true, Keys: keys, Data: []byte(tc.data)}
				p := ModelUnit(context.Background(), UnitInput{ID: "user", Kind: "user", Files: []FileInput{f}})
				if n := len(nodesOfKind(p, KindSettings)); n != 0 {
					t.Errorf("%d settings nodes, want none", n)
				}
				if got := resolveOne(t, nodeFor(t, p, KindFile, f.Path), "/parsed"); got.String() != "false" {
					t.Errorf("parsed = %v, want false", got)
				}
				if diff := cmp.Diff([]Unparsed{{Unit: "user", Path: f.Path, Kinds: []string{KindSettings}}}, p.Unparsed); diff != "" {
					t.Errorf("unparsed mismatch (-want +got):\n%s", diff)
				}
				if len(p.Diagnostics) == 0 {
					t.Error("no diagnostic")
				}
			})
		}
	}
}

// TestEnvironment: container when a container marker file exists, ci when CI
// or GITHUB_ACTIONS is true, workstation otherwise; nothing is read from the
// real environment or file system.
func TestEnvironment(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		env   map[string]string
		files []string
		want  string
	}{
		{"nothing", nil, nil, "workstation"},
		{"dockerenv", nil, []string{"/.dockerenv"}, "container"},
		{"containerenv", nil, []string{"/run/.containerenv"}, "container"},
		{"ci", map[string]string{"CI": "true"}, nil, "ci"},
		{"github actions", map[string]string{"GITHUB_ACTIONS": "true"}, nil, "ci"},
		{"ci not true", map[string]string{"CI": "1"}, nil, "workstation"},
		{"container first", map[string]string{"CI": "true"}, []string{"/.dockerenv"}, "container"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			exists := func(p string) bool {
				for _, f := range tt.files {
					if f == p {
						return true
					}
				}
				return false
			}
			if got := Environment(func(k string) string { return tt.env[k] }, exists); got != tt.want {
				t.Errorf("Environment = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestModelOutOfDomainInputs: inputs outside §3.4's domain never produce an
// out-of-domain value. A Codex file named only ".config.toml" has profile
// null; an unknown symlink value is Unknown, not copied; a path listed twice
// yields one file node and one settings node.
func TestModelOutOfDomainInputs(t *testing.T) {
	t.Parallel()
	toml := func(p string) FileInput {
		return FileInput{Path: p, Client: "codex", Scope: model.ScopeUser, Format: "toml", Settings: true, Data: []byte("model = \"o3\"\n")}
	}
	other := func(p, link string) FileInput {
		return FileInput{Path: p, Client: "codex", Scope: model.ScopeProject, Format: "markdown", Parsed: true, Symlink: link}
	}
	u := UnitInput{ID: "u", Kind: "repository", Files: []FileInput{
		toml("~/.codex/.config.toml"),
		toml("~/.codex/config.toml"), toml("~/.codex/config.toml"),
		other("a.md", ""), other("b.md", "outside"), other("c.md", "elsewhere"),
	}}
	p := ModelUnit(context.Background(), u)
	if v := resolveOne(t, nodeFor(t, p, KindSettings, "~/.codex/.config.toml"), "/profile"); v.Kind() != model.KindNull {
		t.Errorf(".config.toml profile = %v, want null", v)
	}
	for file, want := range map[string]string{"a.md": `"none"`, "b.md": `"outside"`, "c.md": "<unknown:symlink_unknown>"} {
		if got := field(t, nodeFor(t, p, KindFile, file), "symlink").String(); got != want {
			t.Errorf("%s symlink = %s, want %s", file, got, want)
		}
	}
	count := map[string]int{}
	for _, n := range p.Nodes {
		if n.File == "~/.codex/config.toml" {
			count[n.Kind]++
		}
	}
	if diff := cmp.Diff(map[string]int{KindFile: 1, KindSettings: 1}, count); diff != "" {
		t.Errorf("nodes of a path listed twice (-want +got):\n%s", diff)
	}
	var paths []string
	for _, n := range nodesOfKind(p, KindClient) {
		paths = stringItems(t, field(t, n, "config_paths"))
	}
	if diff := cmp.Diff([]string{"a.md", "b.md", "c.md", "~/.codex/.config.toml", "~/.codex/config.toml"}, paths); diff != "" {
		t.Errorf("config_paths (-want +got):\n%s", diff)
	}
}
