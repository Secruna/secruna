// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/mcpid"
)

// mcpClientsDir holds one directory per client row of scan-engine §8.1:
// the client files with flat names and expected-model.json.
const mcpClientsDir = "../../../testdata/fixtures/discovery/mcp-clients"

// mcpClientFile is one input of a client case: src is the fixture file name,
// path the logical path discovery gives it.
type mcpClientFile struct {
	src, path, client, format string
	scope                     model.Scope
}

type mcpClientCase struct {
	name  string
	files []mcpClientFile
}

// mcpClientCases are the client rows of §8.1; the plugin .mcp.json of the
// Claude Code row is a case of its own.
func mcpClientCases() []mcpClientCase {
	return []mcpClientCase{
		{"claude-code", []mcpClientFile{
			{"dot-mcp.json", ".mcp.json", "claude-code", "json", model.ScopeProject},
			{"dot-claude.json", "~/.claude.json", "claude-code", "json", model.ScopeUser},
			{"managed-mcp.json", "/etc/claude-code/managed-mcp.json", "claude-code", "json", model.ScopeManaged},
		}},
		{"claude-code-plugin", []mcpClientFile{
			{"plugin-mcp.json", "~/.claude/plugins/cache/acme/tools/1.0.0/.mcp.json", "claude-code", "json", model.ScopeUser},
		}},
		{"cursor", []mcpClientFile{
			{"project-mcp.json", ".cursor/mcp.json", "cursor", "json", model.ScopeProject},
			{"user-mcp.json", "~/.cursor/mcp.json", "cursor", "json", model.ScopeUser},
		}},
		{"codex", []mcpClientFile{
			{"user-config.toml", "~/.codex/config.toml", "codex", "toml", model.ScopeUser},
			{"project-config.toml", ".codex/config.toml", "codex", "toml", model.ScopeProject},
			{"system-config.toml", "/etc/codex/config.toml", "codex", "toml", model.ScopeManaged},
		}},
		{"copilot", []mcpClientFile{
			{"user-mcp-config.json", "~/.copilot/mcp-config.json", "copilot", "json", model.ScopeUser},
			{"repo-mcp.json", ".github/mcp.json", "copilot", "json", model.ScopeProject},
		}},
		{"vscode", []mcpClientFile{
			{"project-mcp.json", ".vscode/mcp.json", "vscode", "jsonc", model.ScopeProject},
			{"user-mcp.json", "~/.config/Code/User/mcp.json", "vscode", "jsonc", model.ScopeUser},
		}},
		{"claude-desktop", []mcpClientFile{
			{"claude-desktop-config.json", "~/Library/Application Support/Claude/claude_desktop_config.json", "claude-desktop", "json", model.ScopeUser},
		}},
	}
}

// produceMCPFile runs ModelMCPFile on one file: project files belong to the
// repository unit at /work/acme, the others to the user unit.
func produceMCPFile(f mcpClientFile, data []byte) Produced {
	u := UnitInput{ID: "user", Kind: "user", OS: "linux", Mode: "local", Environment: "workstation"}
	ids := mcpid.Context{Home: "/home/alice"}
	if isRepoScope(f.scope) {
		u.ID, u.Kind, ids.Workspace = acmeRepo, "repository", "/work/acme"
	}
	return ModelMCPFile(context.Background(), u, FileInput{
		Path: f.path, Client: f.client, Scope: f.scope, Format: f.format, Size: int64(len(data)), Data: data,
	}, ids)
}

// produceMCPCase concatenates the results of every file of a case.
func produceMCPCase(t *testing.T, c mcpClientCase) Produced {
	t.Helper()
	var out Produced
	for _, f := range c.files {
		raw, err := os.ReadFile(filepath.Join(mcpClientsDir, c.name, f.src))
		if err != nil {
			t.Fatalf("read fixture: %v", err)
		}
		p := produceMCPFile(f, expandSecretTemplates(t, raw))
		out.Nodes = append(out.Nodes, p.Nodes...)
		out.Diagnostics = append(out.Diagnostics, p.Diagnostics...)
		out.Unparsed = append(out.Unparsed, p.Unparsed...)
	}
	return out
}

func mcpCase(t *testing.T, name string) Produced {
	t.Helper()
	for _, c := range mcpClientCases() {
		if c.name == name {
			return produceMCPCase(t, c)
		}
	}
	t.Fatalf("no case %s", name)
	return Produced{}
}

// TestModelMCPClientsGolden: every client fixture yields the nodes of its
// expected-model.json (criterion 1), and no value that must stay out of the
// model (the synthetic secret, the plain env value and the other keys of
// ~/.claude.json) appears in the rendered model.
func TestModelMCPClientsGolden(t *testing.T) {
	t.Parallel()
	for _, c := range mcpClientCases() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := renderProduced(t, produceMCPCase(t, c))
			for _, leak := range []string{syntheticSecret, "acme-plain-value", "fixture prompt text", "alice@example.com", "not-kept"} {
				if bytes.Contains(got, []byte(leak)) {
					t.Errorf("rendered model contains %q", leak)
				}
			}
			want, err := os.ReadFile(filepath.Join(mcpClientsDir, c.name, "expected-model.json"))
			if err != nil {
				t.Fatalf("read expected: %v", err)
			}
			if !reflect.DeepEqual(decodeAny(t, got), decodeAny(t, want)) {
				t.Errorf("model differs from %s/expected-model.json\n got: %s", c.name, got)
			}
		})
	}
}

// mcpNode returns the only node of file with the given name.
func mcpNode(t *testing.T, p Produced, file, name string) model.Node {
	t.Helper()
	var found []model.Node
	for _, n := range p.Nodes {
		if s, _ := field(t, n, "name").Str(); n.File == file && s == name {
			found = append(found, n)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d nodes %s in %s, want 1", len(found), name, file)
	}
	return found[0]
}

// probes returns the pointers of every secret probe under v.
func probes(v model.Value, at string) []string {
	if _, ok := v.Secret(); ok {
		return []string{at}
	}
	var out []string
	for _, m := range v.Members() {
		out = append(out, probes(m.Value, at+"/"+pointerToken(m.Key))...)
	}
	for i, it := range v.Items() {
		out = append(out, probes(it, at+"/"+strconv.Itoa(i))...)
	}
	return out
}

// TestModelMCPCodexBearerEnvVar: bearer_token_env_var is a variable name in
// env_var_names, and the server holds no secret probe (criterion 2).
func TestModelMCPCodexBearerEnvVar(t *testing.T) {
	t.Parallel()
	n := mcpNode(t, mcpCase(t, "codex"), "~/.codex/config.toml", "tracker")
	var got []string
	for _, v := range field(t, n, "env_var_names").Items() {
		s, _ := v.Str()
		got = append(got, s)
	}
	if !slices.Contains(got, "LINEAR_TOKEN") {
		t.Errorf("env_var_names = %v, want LINEAR_TOKEN in it", got)
	}
	if p := probes(n.Root(), ""); len(p) != 0 {
		t.Errorf("secret probes at %v, want none", p)
	}
}

// TestModelMCPSameServerTwoScopes: one server in .mcp.json and in
// ~/.claude.json is two nodes, scopes project and user, one launch_id
// (criterion 3).
func TestModelMCPSameServerTwoScopes(t *testing.T) {
	t.Parallel()
	p := mcpCase(t, "claude-code")
	project, user := mcpNode(t, p, ".mcp.json", "files"), mcpNode(t, p, "~/.claude.json", "files")
	if project.Scope != model.ScopeProject || user.Scope != model.ScopeUser {
		t.Errorf("scopes %s and %s, want project and user", project.Scope, user.Scope)
	}
	a, _ := field(t, project, "launch_id").Str()
	b, _ := field(t, user, "launch_id").Str()
	if !strings.HasPrefix(a, "sl1:") || a != b {
		t.Errorf("launch_id %q and %q, want one sl1: id", a, b)
	}
}

// TestModelMCPClaudeJSONOutcomes: an env value of ~/.claude.json is only its
// outcome, never the value, and the nodes are privacy-restricted
// (criterion 4). The secret outcome is a probe, so that rules still see a
// secret, and that probe holds the outcome form, not the secret.
func TestModelMCPClaudeJSONOutcomes(t *testing.T) {
	t.Parallel()
	p := mcpCase(t, "claude-code")
	for _, c := range []struct{ name, ptr, want string }{
		{"files", "/env/LINEAR_API_KEY", "<reference>"},
		{"tracker", "/env/TEAM", "<not_secret>"},
	} {
		n := mcpNode(t, p, "~/.claude.json", c.name)
		if !n.PrivacyRestricted {
			t.Errorf("%s: not privacy_restricted", c.name)
		}
		v := resolveOne(t, n, c.ptr)
		if _, isProbe := v.Secret(); isProbe {
			t.Errorf("%s %s: holds a probe, want the outcome only", c.name, c.ptr)
		}
		if s, _ := v.Str(); s != c.want {
			t.Errorf("%s %s = %q, want %q", c.name, c.ptr, s, c.want)
		}
	}
	tracker := mcpNode(t, p, "~/.claude.json", "tracker")
	probe, ok := resolveOne(t, tracker, "/env/GITHUB_TOKEN").Secret()
	if !ok {
		t.Fatal("secret outcome is not a probe")
	}
	if s := probe.Summary(); s.Length == len(syntheticSecret) || s.Prefix4 == syntheticSecret[:4] {
		t.Errorf("probe summary %+v is the summary of the secret value", s)
	}
	if tracker.Scope != model.ScopeLocal {
		t.Errorf("projects entry scope %s, want local", tracker.Scope)
	}
}

// TestModelMCPRestrictedHelpers: §2.9 discards headersHelper, so neither
// its absence nor its effect on authentication can be assessed (§8.1).
func TestModelMCPRestrictedHelpers(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, entry string
		authorized  bool
		helpers     int
	}{
		{"absent", `"url":"https://mcp.example.com"`, false, 0},
		{"present", `"url":"https://mcp.example.com","headersHelper":"./bin/not-kept.sh"`, false, 1},
		{"wrong type", `"url":"https://mcp.example.com","headersHelper":42`, false, 1},
		{"authorization", `"url":"https://mcp.example.com","headers":{"Authorization":"${API_KEY}"}`, true, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			servers := `{"srv":{` + c.entry + `}}`
			data := []byte(`{"mcpServers":` + servers + `,"projects":{"/work/acme":{"mcpServers":` + servers + `}}}`)
			u := UnitInput{ID: "user", Kind: "user"}
			for _, restricted := range []bool{true, false} {
				f := FileInput{Path: "~/.claude.json", Client: ClientClaudeCode, Format: "json", Scope: model.ScopeUser, Data: data}
				if !restricted {
					f.Path, f.Scope = ".mcp.json", model.ScopeProject
				}
				p := ModelMCPServers(context.Background(), u, f, mcpid.Context{})
				wantScopes := []model.Scope{model.ScopeProject}
				if restricted {
					wantScopes = []model.Scope{model.ScopeUser, model.ScopeLocal}
				}
				var scopes []model.Scope
				for _, n := range p.Nodes {
					scopes = append(scopes, n.Scope)
					helpers := field(t, n, "helper_commands")
					if restricted {
						if !helpers.IsUnknown() || helpers.UnknownReason() != reasonUnparsed {
							t.Errorf("%s helpers = %v, want Unknown(input_unparsed)", n.Scope, helpers)
						}
					} else if helpers.Kind() != model.KindList || helpers.Len() != c.helpers {
						t.Errorf("unrestricted helpers = %v, want parsed list", helpers)
					}
					auth := field(t, n, "auth_header_present")
					wantUnknown := !c.authorized && (restricted || c.name == "present" || c.name == "wrong type")
					if wantUnknown {
						if !auth.IsUnknown() || auth.UnknownReason() != reasonUnparsed {
							t.Errorf("%s auth = %v, want Unknown(input_unparsed)", f.Path, auth)
						}
					} else if b, ok := auth.Bool(); !ok || b != c.authorized {
						t.Errorf("%s auth = %v, want %v", f.Path, auth, c.authorized)
					}
				}
				if diff := cmp.Diff(wantScopes, scopes); diff != "" {
					t.Errorf("scopes (-want +got):\n%s", diff)
				}
				if len(p.Diagnostics) != 0 || len(p.Unparsed) != 0 {
					t.Errorf("diagnostics %v; unparsed %v", p.Diagnostics, p.Unparsed)
				}
			}
		})
	}
}

// TestModelMCPReferencesAreNotSecrets: every variable-reference form of the
// fixtures (${VAR}, ${env:VAR}, $VAR, ${VAR:-default}, ${input:id}, Codex
// variable names) is not a secret probe (difference D-13); the only probes of
// all cases are the secret outcome of ~/.claude.json and the literal Codex
// oauth.client_secret.
func TestModelMCPReferencesAreNotSecrets(t *testing.T) {
	t.Parallel()
	var got []string
	for _, c := range mcpClientCases() {
		for _, n := range produceMCPCase(t, c).Nodes {
			name, _ := field(t, n, "name").Str()
			for _, ptr := range probes(n.Root(), "") {
				got = append(got, n.File+" "+name+" "+ptr)
			}
		}
	}
	want := []string{"~/.claude.json tracker /env/GITHUB_TOKEN", "~/.codex/config.toml billing /oauth/client_secret"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("probes = %v, want %v", got, want)
	}
}

// TestModelMCPFileFailClosed: a file that does not parse, or whose server
// container or entry has the wrong type, yields no node, one parse_error
// and the unparsed record; the parse_error of ~/.claude.json has no excerpt.
func TestModelMCPFileFailClosed(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		f    mcpClientFile
		src  string
	}{
		{"codex toml", mcpClientFile{path: "~/.codex/config.toml", client: "codex", format: "toml", scope: model.ScopeUser}, "[mcp_servers.a\ncommand = 1"},
		{"codex entry not a table", mcpClientFile{path: "~/.codex/config.toml", client: "codex", format: "toml", scope: model.ScopeUser}, "mcp_servers = { a = 1 }"},
		{"claude.json truncated", mcpClientFile{path: "~/.claude.json", client: "claude-code", format: "json", scope: model.ScopeUser}, `{"mcpServers": {"a": {"command": "secret-ish`},
		{"claude.json project servers", mcpClientFile{path: "~/.claude.json", client: "claude-code", format: "json", scope: model.ScopeUser}, `{"projects": {"/w": {"mcpServers": []}}}`},
		{"vscode servers", mcpClientFile{path: ".vscode/mcp.json", client: "vscode", format: "jsonc", scope: model.ScopeProject}, `{"servers": "npx"}`},
		{"cursor entry", mcpClientFile{path: ".cursor/mcp.json", client: "cursor", format: "json", scope: model.ScopeProject}, `{"mcpServers": {"a": []}}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			p := produceMCPFile(c.f, []byte(c.src))
			if len(p.Nodes) != 0 || len(p.Diagnostics) != 1 || p.Diagnostics[0].Code != CodeParseError {
				t.Fatalf("nodes %d, diagnostics %v", len(p.Nodes), p.Diagnostics)
			}
			if strings.Contains(p.Diagnostics[0].Message, "secret-ish") {
				t.Errorf("diagnostic echoes the input: %q", p.Diagnostics[0].Message)
			}
			if len(p.Unparsed) != 1 || !reflect.DeepEqual(p.Unparsed[0].Kinds, []string{KindMCPServer}) {
				t.Errorf("unparsed = %v", p.Unparsed)
			}
		})
	}
}

// TestModelMCPBadEntryKeepsOthers: an entry that is not an object yields no
// node, one parse_error and one unparsed record for the file, and the other
// entries keep their nodes and their launch identity. A repeated name whose
// last value is not an object does not fall back to the earlier one.
func TestModelMCPBadEntryKeepsOthers(t *testing.T) {
	t.Parallel()
	codex := mcpClientFile{path: "~/.codex/config.toml", client: "codex", format: "toml", scope: model.ScopeUser}
	claude := mcpClientFile{path: "~/.claude.json", client: "claude-code", format: "json", scope: model.ScopeUser}
	vscode := mcpClientFile{path: ".vscode/mcp.json", client: "vscode", format: "jsonc", scope: model.ScopeProject}
	for _, c := range []struct {
		name, src string
		f         mcpClientFile
		want      []string
		diags     int
	}{
		{"between two", `{"mcpServers": {"a": {"command": "x"}, "b": 1, "c": {"command": "y"}}}`, projectMCP(), []string{"a", "c"}, 1},
		{"two bad", `{"mcpServers": {"a": [], "b": null, "c": {"command": "y"}}}`, projectMCP(), []string{"c"}, 2},
		{"repeated name", `{"mcpServers": {"a": {"command": "x"}, "a": 1, "c": {"command": "y"}}}`, projectMCP(), []string{"c"}, 1},
		{"codex", "[mcp_servers]\na = 1\n[mcp_servers.c]\ncommand = \"y\"", codex, []string{"c"}, 1},
		{"vscode", `{"servers": {"a": "x", "c": {"command": "y"}}}`, vscode, []string{"c"}, 1},
		{"claude.json", `{"mcpServers": {"a": {"command": "x"}}, "projects": {"/w": {"mcpServers": {"b": 1, "c": {"command": "y"}}}}}`, claude, []string{"a", "c"}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			for producer, p := range map[string]Produced{"ModelMCPFile": produceMCPFile(c.f, []byte(c.src)), "ModelMCPServers": produceServers(c.f, c.src)} {
				var got []string
				for _, n := range p.Nodes {
					got = append(got, strAt(t, n, "/name"))
					if id := strAt(t, n, "/launch_id"); !strings.HasPrefix(id, "sl1:") {
						t.Errorf("%s: launch_id = %q, want an sl1: id", producer, id)
					}
				}
				if diff := cmp.Diff(c.want, got); diff != "" {
					t.Errorf("%s: nodes (-want +got):\n%s", producer, diff)
				}
				diags := slices.DeleteFunc(slices.Clone(p.Diagnostics), func(d Diagnostic) bool { return d.Code == CodeDuplicateKey })
				if len(diags) != c.diags {
					t.Errorf("%s: diagnostics %v, want %d", producer, diags, c.diags)
				}
				for _, d := range diags {
					if d.Code != CodeParseError || d.Line == 0 || (c.f.path == claude.path && d.Key != "") {
						t.Errorf("%s: diagnostic %+v, want a parse_error with a line and, for ~/.claude.json, no key", producer, d)
					}
				}
				if len(p.Unparsed) != 1 || !reflect.DeepEqual(p.Unparsed[0].Kinds, []string{KindMCPServer}) {
					t.Errorf("%s: unparsed = %v, want one mcp_server record", producer, p.Unparsed)
				}
			}
		})
	}
}

// TestModelMCPReferenceDefault: a literal default of ${VAR:-default} is
// checked as a value of its own: a secret default is a probe, and any other
// default stays readable in the reference.
func TestModelMCPReferenceDefault(t *testing.T) {
	t.Parallel()
	copilot := mcpClientFile{path: ".github/mcp.json", client: "copilot", format: "json", scope: model.ScopeProject}
	for _, c := range []struct {
		name, value string
		secret      bool
	}{
		{"no default", "${TOKEN}", false},
		{"plain default", "${TOKEN:-none}", false},
		{"secret default", "${TOKEN:-" + syntheticSecret + "}", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			n := oneServer(t, copilot, "s", `{"url": "https://mcp.example.com/mcp", "headers": {"Authorization": "`+c.value+`"}}`)
			v := resolveOne(t, n, "/headers/Authorization")
			if _, ok := v.Secret(); ok != c.secret {
				t.Fatalf("secret probe %v, want %v", ok, c.secret)
			}
			if s, _ := v.Str(); !c.secret && s != c.value {
				t.Errorf("value = %q, want %q", s, c.value)
			}
			if b, err := n.Root().MarshalJSON(); err != nil || bytes.Contains(b, []byte(syntheticSecret)) {
				t.Errorf("rendered node holds the secret default (error %v)", err)
			}
		})
	}
}

// addMCPSeeds adds the client fixtures and two malformed files to the corpus
// of FuzzModelHooks, which also runs checkMCPProducers.
func addMCPSeeds(f *testing.F) {
	f.Helper()
	for _, c := range mcpClientCases() {
		for _, cf := range c.files {
			data, err := os.ReadFile(filepath.Join(mcpClientsDir, c.name, cf.src))
			if err != nil {
				f.Fatalf("read fixture: %v", err)
			}
			f.Add(expandSecretTemplates(f, data))
		}
	}
	f.Add([]byte(`{"mcpServers": {"a": 1, "a": {"command": "x"}, "b": {"command": 1, "args": {}}}}`))
	f.Add([]byte("mcp_servers = { a = 1, b = { command = \"x\", env_vars = [1] } }"))
}

// checkMCPProducers: any content, read as each client format, does not panic;
// a parse_error always comes with an Unparsed record, so that a rule cannot
// report no match on what was not read; and ModelMCPServers yields the same
// number of nodes as ModelMCPFile.
func checkMCPProducers(t *testing.T, data []byte) {
	t.Helper()
	for _, cf := range []mcpClientFile{
		{path: ".mcp.json", client: "claude-code", format: "json", scope: model.ScopeProject},
		{path: "~/.claude.json", client: "claude-code", format: "json", scope: model.ScopeUser},
		{path: ".cursor/mcp.json", client: "cursor", format: "json", scope: model.ScopeProject},
		{path: "~/.codex/config.toml", client: "codex", format: "toml", scope: model.ScopeUser},
		{path: ".github/mcp.json", client: "copilot", format: "json", scope: model.ScopeProject},
		{path: ".vscode/mcp.json", client: "vscode", format: "jsonc", scope: model.ScopeProject},
	} {
		p := produceMCPFile(cf, data)
		failed := slices.ContainsFunc(p.Diagnostics, func(d Diagnostic) bool { return d.Code == CodeParseError })
		if failed && len(p.Unparsed) != 1 {
			t.Fatalf("%s: a parse_error with %d unparsed records", cf.path, len(p.Unparsed))
		}
		if s := produceServers(cf, string(data)); len(s.Nodes) != len(p.Nodes) {
			t.Fatalf("%s: ModelMCPServers yields %d nodes, ModelMCPFile %d", cf.path, len(s.Nodes), len(p.Nodes))
		}
	}
}

// TestModelMCPWrongFieldTypes: a field of the wrong type is Unknown, never
// absent: Codex env_vars, Copilot tools, Codex enabled.
func TestModelMCPWrongFieldTypes(t *testing.T) {
	t.Parallel()
	codex := mcpClientFile{path: "~/.codex/config.toml", client: "codex", format: "toml", scope: model.ScopeUser}
	copilot := mcpClientFile{path: ".github/mcp.json", client: "copilot", format: "json", scope: model.ScopeProject}
	for _, c := range []struct {
		name, ptr string
		f         mcpClientFile
		src       string
	}{
		{"env_vars", "/env_var_names", codex, "[mcp_servers.a]\ncommand = \"x\"\nenv_vars = \"A\""},
		{"env_vars launch", "/launch_id", codex, "[mcp_servers.a]\ncommand = \"x\"\nenv_vars = [1]"},
		{"enabled", "/enabled", codex, "[mcp_servers.a]\ncommand = \"x\"\nenabled = \"yes\""},
		{"tools", "/approval", copilot, `{"mcpServers": {"a": {"command": "x", "tools": "*"}}}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			p := produceMCPFile(c.f, []byte(c.src))
			if len(p.Nodes) != 1 {
				t.Fatalf("nodes %d, diagnostics %v", len(p.Nodes), p.Diagnostics)
			}
			if r, _ := p.Nodes[0].Resolve(c.ptr); r.Status() != model.StatusUnknown {
				t.Errorf("%s status %v, want unknown", c.ptr, r.Status())
			}
		})
	}
}
