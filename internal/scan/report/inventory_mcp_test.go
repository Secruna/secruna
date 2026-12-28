// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/schema"
)

const discoveryDir = "../../../testdata/fixtures/discovery"

// inventorySecret is the value of {{secret:github_token:1}}, assembled so
// that no secret-shaped literal is stored.
const inventorySecret = "gh" + "p_" + "0123456789abcdefghij" + "ABCDEFGHIJKLMNOP"

const acmeUnit = "github.com/acme/app"

// fixtureSecrets are the values of every {{secret:<pattern>:<n>}} template
// the fixture set may use. A template without a value fails the test, so
// every probe of the corpus is in the leak list of
// TestMCPInventoryNoSecretOrValue.
func fixtureSecrets() map[string]string {
	return map[string]string{"github_token:1": inventorySecret}
}

// expandSecrets replaces every secret template of raw by its value.
func expandSecrets(t *testing.T, raw []byte) []byte {
	t.Helper()
	re := regexp.MustCompile(`\{\{secret:([a-z0-9_]+):([0-9]+)\}\}`)
	out := re.ReplaceAllFunc(raw, func(m []byte) []byte {
		sub := re.FindSubmatch(m)
		v, ok := fixtureSecrets()[string(sub[1])+":"+string(sub[2])]
		if !ok {
			t.Fatalf("secret template %s has no value in fixtureSecrets", m)
		}
		return []byte(v)
	})
	if bytes.Contains(out, []byte("{{secret")) {
		t.Fatalf("an unexpanded secret template is left")
	}
	return out
}

type mcpFixture struct {
	src, path, client, format string
	scope                     model.Scope
	alsoReadBy                []string
}

// mcpFixtures is the fixture set: the MCP client files and the
// inventory fixture.
func mcpFixtures() []mcpFixture {
	return []mcpFixture{
		{"mcp-inventory/dot-mcp.json", ".mcp.json", "claude-code", "json", model.ScopeProject, []string{"copilot"}},
		{"mcp-clients/claude-code/dot-mcp.json", ".mcp.json", "claude-code", "json", model.ScopeProject, []string{"copilot"}},
		{"mcp-clients/claude-code/dot-claude.json", "~/.claude.json", "claude-code", "json", model.ScopeUser, nil},
		{"mcp-clients/claude-code/managed-mcp.json", "/etc/claude-code/managed-mcp.json", "claude-code", "json", model.ScopeManaged, nil},
		{"mcp-clients/cursor/project-mcp.json", ".cursor/mcp.json", "cursor", "json", model.ScopeProject, nil},
		{"mcp-clients/cursor/user-mcp.json", "~/.cursor/mcp.json", "cursor", "json", model.ScopeUser, nil},
		{"mcp-clients/codex/user-config.toml", "~/.codex/config.toml", "codex", "toml", model.ScopeUser, nil},
		{"mcp-clients/codex/project-config.toml", ".codex/config.toml", "codex", "toml", model.ScopeProject, nil},
		{"mcp-clients/codex/system-config.toml", "/etc/codex/config.toml", "codex", "toml", model.ScopeManaged, nil},
		{"mcp-clients/copilot/user-mcp-config.json", "~/.copilot/mcp-config.json", "copilot", "json", model.ScopeUser, nil},
		{"mcp-clients/copilot/repo-mcp.json", ".github/mcp.json", "copilot", "json", model.ScopeProject, nil},
		{"mcp-clients/vscode/project-mcp.json", ".vscode/mcp.json", "vscode", "jsonc", model.ScopeProject, nil},
		{"mcp-clients/vscode/user-mcp.json", "~/.config/Code/User/mcp.json", "vscode", "jsonc", model.ScopeUser, nil},
		{"mcp-clients/claude-desktop/claude-desktop-config.json", "~/Library/Application Support/Claude/claude_desktop_config.json", "claude-desktop", "json", model.ScopeUser, nil},
	}
}

// fixtureNodes returns the mcp_server nodes of one fixture file: project
// files belong to the repository unit at /work/acme, the others to the user
// unit.
func fixtureNodes(t *testing.T, f mcpFixture) []model.Node {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(discoveryDir, f.src))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	data := expandSecrets(t, raw)
	u := parse.UnitInput{ID: "user", Kind: "user", OS: "linux", Mode: "local", Environment: "workstation"}
	ids := mcpid.Context{Home: "/home/alice"}
	if f.scope == model.ScopeProject {
		u.ID, u.Kind, ids.Workspace = acmeUnit, "repository", "/work/acme"
	}
	p := parse.ModelMCPServers(context.Background(), u, parse.FileInput{
		Path: f.path, Client: f.client, Scope: f.scope, Format: f.format, Size: int64(len(data)), Data: data, AlsoReadBy: f.alsoReadBy,
	}, ids)
	if len(p.Nodes) == 0 {
		t.Fatalf("%s: no node, diagnostics %v", f.src, p.Diagnostics)
	}
	return p.Nodes
}

func allFixtureNodes(t *testing.T) []model.Node {
	t.Helper()
	var nodes []model.Node
	for _, f := range mcpFixtures() {
		nodes = append(nodes, fixtureNodes(t, f)...)
	}
	return nodes
}

// recordJSON renders v without HTML escaping, so that <secret:pattern> is
// searchable.
func recordJSON(t *testing.T, v any) string {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func recordNamed(t *testing.T, recs []MCPServerRecord, path, name string) MCPServerRecord {
	t.Helper()
	for _, r := range recs {
		if r.ConfigPath == path && r.Name == name {
			return r
		}
	}
	t.Fatalf("no record %s in %s", name, path)
	return MCPServerRecord{}
}

// TestMCPInventoryNpxAPIKey: the record of an `npx … --api-key <token>`
// server shows command npx, the package coordinate and pinned, and no
// argument (criterion 2).
func TestMCPInventoryNpxAPIKey(t *testing.T) {
	t.Parallel()
	recs, _ := MCPInventory(fixtureNodes(t, mcpFixtures()[0]))
	r := recordNamed(t, recs, ".mcp.json", "files")
	t.Logf("record: %s", recordJSON(t, r))
	want := MCPPackage{Manager: "npm", Name: "@acme/mcp-files", Version: ptr("1.4.2"), Pinned: true, Coordinate: "npm:@acme/mcp-files@1.4.2"}
	if r.Command != "npx" || r.Package == nil || !reflect.DeepEqual(*r.Package, want) || r.Pinned == nil || !*r.Pinned {
		t.Errorf("record = %s", recordJSON(t, r))
	}
	if r.Transport != "stdio" || !strings.HasPrefix(r.LaunchID, "sl1:") || !strings.HasPrefix(r.EntrySHA256, "sha256:") {
		t.Errorf("record = %s", recordJSON(t, r))
	}
	if !reflect.DeepEqual(r.EnvKeys, []string{"GITHUB_TOKEN", "TEAM"}) || !reflect.DeepEqual(r.AlsoReadBy, []string{"copilot"}) || r.RepoLocal {
		t.Errorf("record = %s", recordJSON(t, r))
	}
	got := recordJSON(t, r)
	for _, arg := range []string{"--api-key", "--label", "acme-argument-value", `"-y"`, inventorySecret, "acme-env-value", "<secret:"} {
		if strings.Contains(got, arg) {
			t.Errorf("record contains %q: %s", arg, got)
		}
	}
	docs, local := recordNamed(t, recs, ".mcp.json", "docs"), recordNamed(t, recs, ".mcp.json", "local")
	if docs.Command != "" || docs.URLHost != "mcp.example.com" || docs.URLScheme != "https" || docs.Transport != "http" || docs.Pinned != nil ||
		!reflect.DeepEqual(docs.HeaderKeys, []string{"Authorization", "X-Org"}) {
		t.Errorf("docs record = %s", recordJSON(t, docs))
	}
	if local.Command != "node" || !local.RepoLocal || local.Package != nil {
		t.Errorf("local record = %s", recordJSON(t, local))
	}
}

// TestMCPInventoryValidates: every inventory record of the fixture set
// validates against #/$defs/mcp_server_record, as part of a whole result
// (criterion 3). A record that breaks the definition fails the same check.
func TestMCPInventoryValidates(t *testing.T) {
	t.Parallel()
	nodes := allFixtureNodes(t)
	recs, skipped := MCPInventory(nodes)
	if len(recs) != 24 || len(recs)+len(skipped) != len(nodes) {
		t.Fatalf("%d records and %d skipped of %d nodes, want 24 records", len(recs), len(skipped), len(nodes))
	}
	render := func(recs []MCPServerRecord) error {
		res, err := Assemble(skeletonInput())
		if err != nil {
			t.Fatal(err)
		}
		inv, err := json.Marshal(map[string]any{"clients": []any{}, "workflows": []any{}, "mcp_servers": recs})
		if err != nil {
			t.Fatal(err)
		}
		res.Inventory = inv
		_, err = RenderJSON(res)
		return err
	}
	if err := render(recs); err != nil {
		t.Fatalf("inventory does not validate: %v", err)
	}
	for name, breakIt := range map[string]func(*MCPServerRecord){
		"entry_sha256": func(r *MCPServerRecord) { r.EntrySHA256 = "sha256:short" },
		"launch_id":    func(r *MCPServerRecord) { r.LaunchID = "" },
		"transport":    func(r *MCPServerRecord) { r.Transport = "local" },
	} {
		bad := slices.Clone(recs)
		breakIt(&bad[0])
		if err := render(bad); err == nil {
			t.Errorf("a record with a wrong %s validates", name)
		}
	}
}

// TestMCPInventoryServersThatCanChange: the inventory tells a server that can
// change at its next start from a pinned one. An npx package without an exact
// version is not pinned, and its version is null when the entry names none;
// an exact version is pinned and kept with the package name, which the
// known-bad feed is matched on. The node says whether npx installs without
// asking.
func TestMCPInventoryServersThatCanChange(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, args string
		want       MCPPackage
		autoYes    bool
	}{
		{"no version", `["-y", "some-mcp"]`, MCPPackage{Manager: "npm", Name: "some-mcp", Coordinate: "npm:some-mcp"}, true},
		{"tag", `["-y", "some-mcp@latest"]`, MCPPackage{Manager: "npm", Name: "some-mcp", Version: ptr("latest"), Coordinate: "npm:some-mcp@latest"}, true},
		{"range", `["some-mcp@^1.4.2"]`, MCPPackage{Manager: "npm", Name: "some-mcp", Version: ptr("^1.4.2"), Coordinate: "npm:some-mcp@^1.4.2"}, false},
		{"exact version", `["some-mcp@1.4.2"]`, MCPPackage{Manager: "npm", Name: "some-mcp", Version: ptr("1.4.2"), Pinned: true, Coordinate: "npm:some-mcp@1.4.2"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			n := serverNode(t, ".mcp.json", model.ScopeProject, `{"command": "npx", "args": `+c.args+`}`)
			recs, skipped := MCPInventory([]model.Node{n})
			if len(recs) != 1 || len(skipped) != 0 {
				t.Fatalf("%d records, %d skipped, want 1 and 0", len(recs), len(skipped))
			}
			r := recs[0]
			if r.Package == nil || !reflect.DeepEqual(*r.Package, c.want) || r.Pinned == nil || *r.Pinned != c.want.Pinned {
				t.Errorf("record = %s, want package %s", recordJSON(t, r), recordJSON(t, c.want))
			}
			v, _ := n.Root().Get("auto_yes")
			if yes, ok := v.Bool(); !ok || yes != c.autoYes {
				t.Errorf("auto_yes = %v, want %v", v, c.autoYes)
			}
		})
	}
}

// TestMCPInventorySameNameInTwoScopes: a server name defined in user and in
// project scope with different commands gives two records, each with its own
// scope, file and identity, so that both definitions can be shown.
func TestMCPInventorySameNameInTwoScopes(t *testing.T) {
	t.Parallel()
	recs, skipped := MCPInventory([]model.Node{
		serverNode(t, "~/.cursor/mcp.json", model.ScopeUser, `{"command": "npx", "args": ["some-mcp@1.4.2"]}`),
		serverNode(t, ".cursor/mcp.json", model.ScopeProject, `{"command": "npx", "args": ["other-mcp@1.4.2"]}`),
	})
	if len(recs) != 2 || len(skipped) != 0 {
		t.Fatalf("%d records, %d skipped, want 2 and 0", len(recs), len(skipped))
	}
	user, project := recordNamed(t, recs, "~/.cursor/mcp.json", "s"), recordNamed(t, recs, ".cursor/mcp.json", "s")
	if user.Scope != "user" || project.Scope != "project" {
		t.Errorf("scopes %q and %q, want user and project", user.Scope, project.Scope)
	}
	if user.LaunchID == project.LaunchID || user.EntrySHA256 == project.EntrySHA256 {
		t.Errorf("two different definitions share an identity: %s", recordJSON(t, recs))
	}
}

// serverNode returns the node of the server s with the entry body, in a
// client file of the given scope.
func serverNode(t *testing.T, file string, scope model.Scope, entry string) model.Node {
	t.Helper()
	u, ids := parse.UnitInput{ID: "user", Kind: "user"}, mcpid.Context{Home: "/home/alice"}
	if scope == model.ScopeProject {
		u, ids.Workspace = parse.UnitInput{ID: acmeUnit, Kind: "repository"}, "/work/acme"
	}
	client := "claude-code"
	if strings.Contains(file, ".cursor/") {
		client = "cursor"
	}
	data := []byte(`{"mcpServers": {"s": ` + entry + `}}`)
	p := parse.ModelMCPServers(context.Background(), u, parse.FileInput{
		Path: file, Client: client, Scope: scope, Format: "json", Size: int64(len(data)), Data: data,
	}, ids)
	if len(p.Nodes) != 1 {
		t.Fatalf("%s: %d nodes, diagnostics %v", file, len(p.Nodes), p.Diagnostics)
	}
	return p.Nodes[0]
}

// recordSchema compiles #/$defs/mcp_server_record alone and returns it with
// the member names it defines. The compiler loads no URL.
func recordSchema(t *testing.T) (*jsonschema.Schema, []string) {
	t.Helper()
	src, ok := schema.Source(schema.ScanV1)
	if !ok {
		t.Fatalf("embedded schema %s not found", schema.ScanV1)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.UseLoader(jsonschema.SchemeURLLoader{})
	const url = "embedded:///scan-v1.schema.json"
	if err := c.AddResource(url, doc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile(url + "#/$defs/mcp_server_record")
	if err != nil {
		t.Fatal(err)
	}
	return sch, slices.Collect(maps.Keys(sch.Properties))
}

// recordProblem returns why r is not a record of the definition: it does not
// validate, or it has a member the definition does not name (the definition
// allows further members, so validation alone would accept one).
func recordProblem(t *testing.T, sch *jsonschema.Schema, members []string, r any) string {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(strings.NewReader(recordJSON(t, r)))
	if err != nil {
		t.Fatal(err)
	}
	if err := sch.Validate(v); err != nil {
		return err.Error()
	}
	obj, _ := v.(map[string]any)
	for k := range obj {
		if !slices.Contains(members, k) {
			return "member " + k + " is not defined"
		}
	}
	return ""
}

// TestMCPInventoryRecordDefinition: every record of the fixture set validates
// against #/$defs/mcp_server_record on its own and has no member outside it
// (criterion 3); a record without a required member, with a wrong type or
// with an args member does not.
func TestMCPInventoryRecordDefinition(t *testing.T) {
	t.Parallel()
	sch, members := recordSchema(t)
	recs, _ := MCPInventory(allFixtureNodes(t))
	for _, r := range recs {
		if msg := recordProblem(t, sch, members, r); msg != "" {
			t.Errorf("%s in %s: %s", r.Name, r.ConfigPath, msg)
		}
	}
	for name, breakIt := range map[string]func(map[string]any){
		"no entry_sha256":  func(m map[string]any) { delete(m, "entry_sha256") },
		"unknown client":   func(m map[string]any) { m["client"] = "acme" },
		"enabled a string": func(m map[string]any) { m["enabled"] = "true" },
		"an args member":   func(m map[string]any) { m["args"] = []any{"--root"} },
	} {
		var bad map[string]any
		if err := json.Unmarshal([]byte(recordJSON(t, recs[0])), &bad); err != nil {
			t.Fatal(err)
		}
		breakIt(bad)
		if recordProblem(t, sch, members, bad) == "" {
			t.Errorf("a record with %s is accepted", name)
		}
	}
}

// TestMCPInventoryProperties: over generated entries, every node gives one
// record or one skipped entry, every record matches the definition, and no
// record holds a secret, an option or an environment value. The generator is
// seeded, so a failure repeats.
func TestMCPInventoryProperties(t *testing.T) {
	t.Parallel()
	sch, members := recordSchema(t)
	rng := rand.New(rand.NewPCG(43, 2)) //nolint:gosec // G404: deterministic test input, not a secret
	commands := []any{"npx", "uvx", "docker", "node", "./bin/srv", inventorySecret, 1, nil}
	args := []any{
		"-y", "run", "--from", "--acme-option", "--api-key", inventorySecret, "@acme/x@1.2.3", "./srv", "file:pkg", "ghcr.io/acme/x:1",
		"git+https://example.com/x@v1", "https://alice:acme-password-value@example.com/x.tgz", "https://example.com/x.tgz?token=" + inventorySecret, 1,
	}
	urls := []any{"https://mcp.example.com/mcp?token=" + inventorySecret, "https://alice:acme-password-value@mcp.example.com", "::", 1}
	records, dropped := 0, 0
	for range 500 {
		entry := map[string]any{"env": map[string]any{"ACME_KEY": "acme-env-value"}}
		if rng.IntN(4) == 0 {
			entry["url"] = urls[rng.IntN(len(urls))]
		} else {
			list := make([]any, rng.IntN(5))
			for i := range list {
				list[i] = args[rng.IntN(len(args))]
			}
			entry["command"], entry["args"] = commands[rng.IntN(len(commands))], list
		}
		data, err := json.Marshal(map[string]any{"mcpServers": map[string]any{"s": entry}})
		if err != nil {
			t.Fatal(err)
		}
		p := parse.ModelMCPServers(t.Context(), parse.UnitInput{ID: acmeUnit, Kind: "repository"},
			parse.FileInput{Path: ".mcp.json", Client: "claude-code", Scope: model.ScopeProject, Format: "json", Data: data, Size: int64(len(data))},
			mcpid.Context{Workspace: "/work/acme"})
		recs, skipped := MCPInventory(p.Nodes)
		if len(p.Nodes) != 1 || len(recs)+len(skipped) != 1 {
			t.Fatalf("%s: %d nodes, %d records, %d skipped", data, len(p.Nodes), len(recs), len(skipped))
		}
		records, dropped = records+len(recs), dropped+len(skipped)
		for _, r := range recs {
			if msg := recordProblem(t, sch, members, r); msg != "" {
				t.Fatalf("%s: %s", data, msg)
			}
		}
		all := recordJSON(t, recs)
		for i := range recs {
			recs[i].Package = nil // an option after --from is the package spec
		}
		rest := recordJSON(t, recs)
		for _, leak := range []string{inventorySecret, "acme-password-value", "acme-env-value"} {
			if strings.Contains(all, leak) {
				t.Fatalf("%s: the inventory contains %q", data, leak)
			}
		}
		for _, option := range []string{"--acme-option", "--api-key"} {
			if strings.Contains(rest, option) {
				t.Fatalf("%s: a member other than package contains %q", data, option)
			}
		}
	}
	if records < 50 || dropped < 50 {
		t.Errorf("%d records and %d skipped: the generator proves too little", records, dropped)
	}
}

// stringLeaves returns every string of a decoded JSON value, keys excluded.
func stringLeaves(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, it := range x {
			out = append(out, stringLeaves(it)...)
		}
		return out
	case map[string]any:
		var out []string
		for _, it := range x {
			out = append(out, stringLeaves(it)...)
		}
		return out
	}
	return nil
}

// strs returns the strings of a list or map field of a node (a probe gives
// its redacted form).
func strs(n model.Node, key string) []string {
	v, _ := n.Root().Get(key)
	var out []string
	for _, it := range v.Items() {
		if s, ok := it.Str(); ok {
			out = append(out, s)
		}
	}
	for _, m := range v.Members() {
		if s, ok := m.Value.Str(); ok {
			out = append(out, s)
		}
	}
	return out
}

// TestMCPInventoryNoSecretOrValue: over the fixture set, no inventory field
// contains the value of a secret probe (criterion 4, FR-1.8), no record
// carries an argument or an environment or header value of its entry, and
// nothing of the entry that got no record leaks.
func TestMCPInventoryNoSecretOrValue(t *testing.T) {
	t.Parallel()
	probes := 0
	for _, f := range mcpFixtures() {
		nodes := fixtureNodes(t, f)
		for _, n := range nodes {
			recs, _ := MCPInventory([]model.Node{n})
			got := recordJSON(t, recs)
			for _, leak := range []string{
				inventorySecret, inventorySecret[:12], "<secret:", "acme-argument-value", "acme-env-value", "acme-header-value",
				"acme-password-value", "acme-not-a-list", "acme-plain-value", "--api-key", "--password", "Bearer",
			} {
				if strings.Contains(got, leak) {
					t.Errorf("%s: inventory contains %q: %s", f.src, leak, got)
				}
			}
			if strings.Contains(recordJSON(t, n.Root()), "<secret:") {
				probes++
			}
			if len(recs) == 0 {
				continue
			}
			var rec map[string]any
			if err := json.Unmarshal([]byte(recordJSON(t, recs[0])), &rec); err != nil {
				t.Fatal(err)
			}
			delete(rec, "package") // the coordinate is the package argument in canonical form
			fields := stringLeaves(rec)
			values := slices.Concat(strs(n, "args"), strs(n, "env"), strs(n, "headers"))
			for _, v := range values {
				if slices.Contains(fields, v) {
					t.Errorf("%s: a record field is the argument, environment or header value %q", f.src, v)
				}
			}
		}
	}
	if probes < 4 {
		t.Errorf("%d fixture nodes hold a secret probe, want at least 4: the corpus proves nothing", probes)
	}
}

// TestMCPInventoryFailClosed: an entry without a launch identity, and a node
// that ModelMCPServers did not complete, get no record and are returned as
// skipped; nodes of other kinds are ignored.
func TestMCPInventoryFailClosed(t *testing.T) {
	t.Parallel()
	nodes := fixtureNodes(t, mcpFixtures()[0])
	recs, skipped := MCPInventory(nodes)
	if len(recs) != 3 || !reflect.DeepEqual(skipped, []MCPSkipped{{Unit: acmeUnit, Path: ".mcp.json"}}) {
		t.Errorf("%d records, skipped %v, want 3 records and the broken entry skipped", len(recs), skipped)
	}
	for _, r := range recs {
		if r.Name == "broken" {
			t.Errorf("the entry without an identity has a record")
		}
	}
	incomplete := model.Node{Kind: parse.KindMCPServer, Unit: "user", File: "~/.cursor/mcp.json", Scope: model.ScopeUser, Client: "cursor", Fields: []model.Member{
		{Key: "name", Value: model.NewString("s", "name", model.Loc{})},
		{Key: "launch_id", Value: model.NewString("sl1:8fjgv8f4dwey3y0nahmjvhdtsk", "launch_id", model.Loc{})},
	}}
	other := model.Node{Kind: "hook", Unit: "user", File: "~/.claude/settings.json"}
	recs, skipped = MCPInventory([]model.Node{incomplete, other})
	if len(recs) != 0 || !reflect.DeepEqual(skipped, []MCPSkipped{{Unit: "user", Path: "~/.cursor/mcp.json"}}) {
		t.Errorf("records %v, skipped %v", recs, skipped)
	}
}

func TestMCPInventoryUnsafePackageSkipped(t *testing.T) {
	t.Parallel()
	for _, spec := range []string{
		"https://alice:{{secret:password:1}}@example.com/x.tgz",
		"https://{{secret:password:1}}@example.com/x.tgz",
		"https://example.com/x.tgz?sig=acme",
		"https://example.com/x.tgz?%74oken=acme",
		"https://example.com/" + inventorySecret + ".tgz",
	} {
		data, err := json.Marshal(map[string]any{"mcpServers": map[string]any{
			"s": map[string]any{"command": "npx", "args": []string{spec}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		p := parse.ModelMCPServers(context.Background(), parse.UnitInput{ID: acmeUnit, Kind: "repository"},
			parse.FileInput{Path: ".mcp.json", Client: "claude-code", Scope: model.ScopeProject, Format: "json", Data: data, Size: int64(len(data))},
			mcpid.Context{Workspace: "/work/acme"})
		if len(p.Nodes) != 1 {
			t.Fatalf("got %d nodes, want 1", len(p.Nodes))
		}
		recs, skipped := MCPInventory(p.Nodes)
		if len(recs) != 0 || !reflect.DeepEqual(skipped, []MCPSkipped{{Unit: acmeUnit, Path: ".mcp.json"}}) {
			t.Error("unsafe package must produce no inventory record and one skipped entry")
		}
	}
}

// withMember returns n with the root member key replaced by v; a nested
// key "package/pinned" replaces a member of that map.
func withMember(n model.Node, key string, v model.Value) model.Node {
	parent, child, nested := strings.Cut(key, "/")
	fields := slices.Clone(n.Fields)
	for i, m := range fields {
		if m.Key != parent {
			continue
		}
		if !nested {
			fields[i].Value = v
			continue
		}
		members := m.Value.Members()
		for j := range members {
			if members[j].Key == child {
				members[j].Value = v
			}
		}
		fields[i].Value = model.NewMap(members, model.Loc{})
	}
	n.Fields = fields
	return n
}

// TestMCPInventoryUnknownSkipped: an Unknown package, package member,
// enabled or approval is never rendered as absent, false or null: the node
// gets no record and is returned as skipped (fail closed, S4).
func TestMCPInventoryUnknownSkipped(t *testing.T) {
	t.Parallel()
	var files model.Node
	for _, n := range fixtureNodes(t, mcpFixtures()[0]) {
		v, _ := n.Root().Get("name")
		if s, _ := v.Str(); s == "files" {
			files = n
		}
	}
	if recs, skipped := MCPInventory([]model.Node{files}); len(recs) != 1 || len(skipped) != 0 {
		t.Fatalf("the complete node: %d records, %d skipped", len(recs), len(skipped))
	}
	unknown := model.NewUnknown("unparsed", model.Loc{})
	str := func(s string) model.Value { return model.NewString(s, "", model.Loc{}) }
	for _, c := range []struct {
		key string
		v   model.Value
	}{
		{"package", unknown},
		{"package/pinned", unknown},
		{"package/manager", unknown},
		{"package/version", unknown},
		{"enabled", unknown},
		{"approval", unknown},
		{"approval/mode", unknown},
		{"pinned", unknown},
		// Each remaining guard on its own: the rest of the node is complete.
		{"name", unknown},
		{"repo_local", unknown},
		{"launch_canonical/t", unknown},
		{"launch_id", str("8fjgv8f4dwey3y0nahmjvhdtsk")},
		{"launch_id", unknown},
		{"entry_sha256", str(strings.Repeat("0", 64))},
		{"entry_sha256", unknown},
	} {
		recs, skipped := MCPInventory([]model.Node{withMember(files, c.key, c.v)})
		if len(recs) != 0 || !reflect.DeepEqual(skipped, []MCPSkipped{{Unit: acmeUnit, Path: ".mcp.json"}}) {
			t.Errorf("%s = %v: records %s, skipped %v, want none and the node skipped", c.key, c.v, recordJSON(t, recs), skipped)
		}
	}
}

// TestMCPInventoryPrivacyRestricted: a record of ~/.claude.json shows the
// server name, the launcher and the package coordinate, and neither the
// entry pointer (it names a project path), nor key names, nor a host
// (scan-engine §2.9 item 5).
func TestMCPInventoryPrivacyRestricted(t *testing.T) {
	t.Parallel()
	recs, skipped := MCPInventory(fixtureNodes(t, mcpFixtures()[2]))
	if len(recs) != 2 || len(skipped) != 0 {
		t.Fatalf("%d records, %d skipped, want 2 and 0", len(recs), len(skipped))
	}
	files := recordNamed(t, recs, "~/.claude.json", "files")
	if files.Command != "npx" || files.Package == nil || files.Package.Coordinate != "npm:@acme/mcp-files@1.4.2" || files.Scope != "user" {
		t.Errorf("record = %s", recordJSON(t, files))
	}
	for _, r := range recs {
		if r.Key != "" || r.EnvKeys != nil || r.HeaderKeys != nil || r.URLHost != "" || r.URLScheme != "" {
			t.Errorf("record shows more than §2.9 allows: %s", recordJSON(t, r))
		}
	}
	if got := recordJSON(t, recs); strings.Contains(got, "/work/acme") || strings.Contains(got, "GITHUB_TOKEN") {
		t.Errorf("inventory names a project path or a key of ~/.claude.json: %s", got)
	}
}

// TestMCPInventoryOrderAndFields: the records are ordered by (unit, client,
// scope, name, config path) whatever the order of the nodes
// (scan-engine §5.7); approval, enabled, feed_matches and also_read_by
// are carried over.
func TestMCPInventoryOrderAndFields(t *testing.T) {
	t.Parallel()
	nodes := allFixtureNodes(t)
	recs, _ := MCPInventory(nodes)
	key := func(r MCPServerRecord) []string { return []string{r.Unit, r.Client, r.Scope, r.Name, r.ConfigPath} }
	if !slices.IsSortedFunc(recs, func(a, b MCPServerRecord) int { return slices.Compare(key(a), key(b)) }) {
		t.Errorf("records are not ordered by (unit, client, scope, name, config path)")
	}
	slices.Reverse(nodes)
	again, _ := MCPInventory(nodes)
	if recordJSON(t, again) != recordJSON(t, recs) {
		t.Errorf("the order of the nodes changes the inventory")
	}

	codex := recordNamed(t, recs, "~/.codex/config.toml", "context")
	if codex.Approval == nil || codex.Approval.Mode != "writes" || !reflect.DeepEqual(codex.Approval.Tools, []string{"delete"}) ||
		codex.Enabled == nil || !*codex.Enabled {
		t.Errorf("context record = %s", recordJSON(t, codex))
	}
	tracker := recordNamed(t, recs, "~/.codex/config.toml", "tracker")
	if tracker.Enabled == nil || *tracker.Enabled || tracker.URLHost != "mcp.example.com" {
		t.Errorf("tracker record = %s", recordJSON(t, tracker))
	}
	for _, r := range recs {
		if r.FeedMatches == nil || len(r.FeedMatches) != 0 || r.AlsoReadBy == nil {
			t.Errorf("%s: feed_matches %v, also_read_by %v, want empty lists", r.Name, r.FeedMatches, r.AlsoReadBy)
		}
		if (r.ConfigPath == ".mcp.json") != (len(r.AlsoReadBy) == 1) {
			t.Errorf("%s in %s: also_read_by %v", r.Name, r.ConfigPath, r.AlsoReadBy)
		}
	}
}
