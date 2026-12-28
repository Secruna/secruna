// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	emitDir        = "testdata/emitpolicy"
	emitUnit       = "github.com/acme/app"
	emitSeed       = "emitpolicy"
	hookCorpusDir  = "../../../testdata/fixtures/hook-payloads"
	redactionTree  = "../../../testdata/fixtures/corpus/redaction"
	builtinFixture = "../../../pkg/policy/testdata/selftest/builtin.yaml"
	// minReplayed is the least number of corpus payloads that must reach the policy.
	minReplayed = 150
	// minLeak is the shortest run of a planted secret that counts as a leak (FR-1.8).
	minLeak = 8
)

func ptr[T any](v T) *T { return &v }

// named is the target of --emit-policy FILE: a path the user named, which may be in a unit.
func named(file string) report.EmitTarget { return report.EmitTarget{Path: file, NamedInUnit: true} }

// emitFile reads a fixture file and expands its secret templates; it returns the
// expanded values with the data.
func emitFile(t *testing.T, name string) ([]byte, []string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(emitDir, name))
	if err != nil {
		t.Fatal(err)
	}
	data, values, err := ruletest.Expand(raw, emitSeed)
	if err != nil {
		t.Fatal(err)
	}
	return data, values
}

// mcpRecords parses one MCP configuration file into inventory records.
func mcpRecords(t *testing.T, u parse.UnitInput, f parse.FileInput, ids mcpid.Context) []report.MCPServerRecord {
	t.Helper()
	p := parse.ModelMCPServers(context.Background(), u, f, ids)
	recs, skipped := report.MCPInventory(p.Nodes)
	if len(skipped) > 0 || len(recs) == 0 {
		t.Fatalf("%s: %d records, %d skipped", f.Path, len(recs), len(skipped))
	}
	return recs
}

// fixtureInput is the inventory of the fixture: three MCP servers in .mcp.json, a
// second definition of github in ~/.claude.json, the publish commands of
// scripts/deploy.sh and the introspected tools of github.
func fixtureInput(t *testing.T) (report.EmitPolicyInput, []string) {
	t.Helper()
	project, v1 := emitFile(t, "dot-mcp.json")
	user, v2 := emitFile(t, "dot-claude.json")
	script, v3 := emitFile(t, "scripts/deploy.sh")
	repo := parse.UnitInput{ID: emitUnit, Kind: "repository", OS: "linux", Mode: "local", Environment: "workstation"}
	home := parse.UnitInput{ID: "user", Kind: "user", OS: "linux", Mode: "local", Environment: "workstation"}
	servers := slices.Concat(
		mcpRecords(t, repo, parse.FileInput{Path: ".mcp.json", Client: "claude-code", Scope: model.ScopeProject, Format: "json", Size: int64(len(project)), Data: project},
			mcpid.Context{Home: "/home/alice", Workspace: "/work/acme"}),
		mcpRecords(t, home, parse.FileInput{Path: "~/.claude.json", Client: "claude-code", Scope: model.ScopeUser, Format: "json", Size: int64(len(user)), Data: user},
			mcpid.Context{Home: "/home/alice"}),
	)
	in := report.EmitPolicyInput{
		Unit: emitUnit, Version: "0.2.0", ScanDate: "2026-12-07", Servers: servers,
		Publish: report.ScriptPublishTooling(emitUnit, "scripts/deploy.sh", script),
	}
	github := launchOf(t, servers, "github", model.ScopeProject)
	in.Tools = []report.IntrospectedTool{
		{Server: "github", LaunchID: github, Name: "get_issue", ReadOnlyHint: ptr(true), DestructiveHint: ptr(false)},
		{Server: "github", LaunchID: github, Name: "create_issue", ReadOnlyHint: ptr(false), DestructiveHint: ptr(false)},
		{Server: "github", LaunchID: github, Name: "list_repos", ReadOnlyHint: ptr(true)},
	}
	return in, slices.Concat(v1, v2, v3)
}

func launchOf(t *testing.T, recs []report.MCPServerRecord, name string, scope model.Scope) string {
	t.Helper()
	for _, r := range recs {
		if r.Name == name && r.Scope == string(scope) {
			return r.LaunchID
		}
	}
	t.Fatalf("no record %s in scope %s", name, scope)
	return ""
}

// guardValidate builds the secruna binary and runs secruna guard validate FILE with a
// fresh SECRUNA_HOME; it returns the exit code and the output. The command runs as a
// child process, so this package does not import internal/cli and its network clients.
func guardValidate(t *testing.T, file string) (int, string) {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "secruna")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "github.com/secruna/secruna/cmd/secruna")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	t.Setenv("SECRUNA_HOME", t.TempDir()) // the child inherits the test's environment
	cmd := exec.CommandContext(t.Context(), bin, "guard", "validate", file)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, string(out)
	case errors.As(err, &exit):
		return exit.ExitCode(), string(out)
	}
	t.Fatalf("run guard validate: %v", err)
	return -1, ""
}

// TestEmitPolicyFixture is criterion 1 (FR-2.9, US-2.4, PRD §10.3 criterion 3): three
// servers with identities and default ask, an Ask rule for terraform apply, observe
// mode, and secruna guard validate exits 0.
func TestEmitPolicyFixture(t *testing.T) {
	in, _ := fixtureInput(t)
	file := filepath.Join(t.TempDir(), "starter.yaml")
	if err := report.WriteEmitPolicy(context.Background(), named(file), in); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	code, out := guardValidate(t, file)
	if code != 0 {
		t.Fatalf("guard validate exit %d:\n%s\n%s", code, out, data)
	}
	t.Logf("secruna guard validate exit %d:\n%s\nemitted file:\n%s", code, out, data)
	doc, err := policy.Parse(data, policy.Options{File: "starter.yaml", Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	if doc.Mode != policy.ModeObserve || doc.Version != 1 || doc.Name != "starter-github.com-acme-app" {
		t.Errorf("mode %q version %d name %q", doc.Mode, doc.Version, doc.Name)
	}
	if !strings.Contains(doc.Description, "0.2.0") || !strings.Contains(doc.Description, "2026-12-07") {
		t.Errorf("description %q names no version or scan date", doc.Description)
	}
	if doc.MCP == nil || doc.MCP.Unlisted != policy.DecisionAsk || len(doc.MCP.Servers) != 3 {
		t.Fatalf("mcp registry: %+v", doc.MCP)
	}
	for _, name := range []string{"github", "tracker", "files"} {
		s, ok := doc.MCP.Servers[name]
		switch {
		case !ok:
			t.Errorf("server %s missing", name)
		case !strings.HasPrefix(s.Identity, "sl1:") || launchOf(t, in.Servers, name, model.ScopeProject) != s.Identity:
			t.Errorf("server %s identity %q is not the project definition", name, s.Identity)
		case s.Default == nil || s.Default.Decision != policy.DecisionAsk:
			t.Errorf("server %s default %+v", name, s.Default)
		}
	}
	if got := doc.MCP.Servers["github"].Tools; len(got) != 1 || got["get_issue"].Decision != policy.DecisionAuto {
		t.Errorf("github tools %+v, want only get_issue: auto", got)
	}
	other := launchOf(t, in.Servers, "github", model.ScopeUser)
	text := string(data)
	for _, want := range []string{
		"# also defined with identity " + other, "annotations are self-declared",
		"unpinned: identity does not pin the code; see SCN-502",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	rules := map[string]policy.Rule{}
	for _, r := range doc.Rules {
		rules[r.ID] = r
	}
	tf, ok := rules["ask-terraform-apply"]
	if !ok || tf.Then.Decision != policy.DecisionAsk || !strings.Contains(tf.Reason, "scripts/deploy.sh") {
		t.Errorf("terraform apply rule %+v (rules %v)", tf, slices.Sorted(mapsKeys(rules)))
	}
	if _, ok := rules["ask-npm-publish"]; !ok || len(rules) != 2 {
		t.Errorf("rules %v, want ask-terraform-apply and ask-npm-publish", slices.Sorted(mapsKeys(rules)))
	}
	if n := len(doc.Tests); n != len(rules)+3 {
		t.Errorf("%d tests, want one per publish rule and one per server", n)
	}
	for _, c := range doc.Tests {
		if c.Expect.Decision != policy.DecisionAsk && (c.Expect.Then == nil || c.Expect.Then.Decision != policy.DecisionAsk) {
			t.Errorf("test %s does not expect ask", c.Name)
		}
	}
	if strings.Contains(text, "-auto-approve") || strings.Contains(text, "--access") || strings.Contains(text, "@acme/") {
		t.Error("an argument or a package of the configuration was copied into the policy")
	}
}

func mapsKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// TestEmitPolicyDeterministic: the same inventory in another order gives the same bytes.
func TestEmitPolicyDeterministic(t *testing.T) {
	in, _ := fixtureInput(t)
	a, err := report.EmitPolicy(in)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(in.Servers)
	slices.Reverse(in.Tools)
	slices.Reverse(in.Publish)
	b, err := report.EmitPolicy(in)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Errorf("output depends on input order:\n%s\n---\n%s", a, b)
	}
}

// TestEmitPolicyRefusesBadInput: no version, no scan date or a malformed one is
// refused and nothing is written (fail closed).
func TestEmitPolicyRefusesBadInput(t *testing.T) {
	good, _ := fixtureInput(t)
	for name, mutate := range map[string]func(*report.EmitPolicyInput){
		"no version":    func(in *report.EmitPolicyInput) { in.Version = "" },
		"bad version":   func(in *report.EmitPolicyInput) { in.Version = "1.0\nmode: enforce" },
		"no date":       func(in *report.EmitPolicyInput) { in.ScanDate = "" },
		"date and time": func(in *report.EmitPolicyInput) { in.ScanDate = "2026-12-07T10:00:00Z" },
	} {
		t.Run(name, func(t *testing.T) {
			in := good
			mutate(&in)
			file := filepath.Join(t.TempDir(), "starter.yaml")
			err := report.WriteEmitPolicy(context.Background(), named(file), in)
			if !errors.Is(err, report.ErrEmitPolicy) {
				t.Errorf("error %v, want ErrEmitPolicy", err)
			}
			if _, statErr := os.Stat(file); !errors.Is(statErr, fs.ErrNotExist) {
				t.Error("a file was written for refused input")
			}
		})
	}
}

// TestEmitPolicyTarget: a path the user did not name is written only when it is known to
// lie outside every scanned unit; a path the user named may lie inside one.
func TestEmitPolicyTarget(t *testing.T) {
	in, _ := fixtureInput(t)
	base := t.TempDir()
	unit, sibling := filepath.Join(base, "repo"), filepath.Join(base, "repo-out")
	for _, d := range []string{filepath.Join(unit, "sub"), sibling} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	type row struct {
		name   string
		target report.EmitTarget
		ok     bool
	}
	rows := []row{
		{"named, in the unit", report.EmitTarget{Path: filepath.Join(unit, "a.yaml"), NamedInUnit: true, UnitRoots: []string{unit}}, true},
		{"in the unit", report.EmitTarget{Path: filepath.Join(unit, "b.yaml"), UnitRoots: []string{unit}}, false},
		{"below the second unit", report.EmitTarget{Path: filepath.Join(unit, "sub", "c.yaml"), UnitRoots: []string{sibling, unit}}, false},
		{"dot segments into the unit", report.EmitTarget{Path: sibling + "/../repo/d.yaml", UnitRoots: []string{unit}}, false},
		{"beside the unit", report.EmitTarget{Path: filepath.Join(sibling, "e.yaml"), UnitRoots: []string{unit}}, true},
		{"unit roots not given", report.EmitTarget{Path: filepath.Join(sibling, "f.yaml")}, false},
		{"unit root missing", report.EmitTarget{Path: filepath.Join(sibling, "g.yaml"), UnitRoots: []string{filepath.Join(base, "gone")}}, false},
		{"empty unit root", report.EmitTarget{Path: filepath.Join(sibling, "h.yaml"), UnitRoots: []string{""}}, false},
		{"directory missing", report.EmitTarget{Path: filepath.Join(base, "gone", "i.yaml"), UnitRoots: []string{unit}}, false},
	}
	if runtime.GOOS != "windows" { // creating a symbolic link needs a privilege there
		link := filepath.Join(base, "link")
		if err := os.Symlink(filepath.Join(unit, "sub"), link); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row{"link into the unit", report.EmitTarget{Path: filepath.Join(link, "j.yaml"), UnitRoots: []string{unit}}, false})
	}
	for _, c := range rows {
		t.Run(c.name, func(t *testing.T) {
			err := report.WriteEmitPolicy(context.Background(), c.target, in)
			_, statErr := os.Stat(c.target.Path)
			if c.ok && (err != nil || statErr != nil) {
				t.Errorf("not written: %v, %v", err, statErr)
			}
			if !c.ok && (!errors.Is(err, report.ErrEmitPolicy) || !errors.Is(statErr, fs.ErrNotExist)) {
				t.Errorf("error %v, stat %v: want ErrEmitPolicy and no file", err, statErr)
			}
			if err != nil && strings.Contains(err.Error(), base) {
				t.Error("the error carries a host path")
			}
		})
	}
}

// TestEmitPolicyOnlyDottedServer: a server name with a dot has no embedded test, because the
// server.tool form of a test cannot name it. The file says so, and a call to the server
// gets the ask of its own default, not of mcp.unlisted.
func TestEmitPolicyOnlyDottedServer(t *testing.T) {
	const name = "acme.docs"
	id := "sl1:" + strings.Repeat("0", 26)
	data, err := report.EmitPolicy(report.EmitPolicyInput{
		Unit: emitUnit, Version: "0.2.0", ScanDate: "2026-12-07",
		Servers: []report.MCPServerRecord{{Name: name, LaunchID: id, Client: "claude-code", Scope: "project"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `# No embedded test for the default of "acme.docs"`) {
		t.Errorf("the file does not say that a default is untested:\n%s", data)
	}
	doc, err := policy.Parse(data, policy.Options{Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Tests) != 0 {
		t.Errorf("tests %+v: a server.tool name would call another server", doc.Tests)
	}
	a := action.Action{Kind: "mcp_call", NativeTool: "mcp__acme.docs__search", MCP: &schema.ActionMCP{Server: name, Tool: "search", ServerIdentity: id}}
	a.Session.Mode = "interactive"
	rec := policy.Evaluate(policy.Subject{Action: &a}, compile(t, doc))
	if rec.Decision != string(policy.DecisionAsk) || rec.RuleID != "default/mcp."+name+".default" {
		t.Errorf("decision %s by %s, want ask by the server default", rec.Decision, rec.RuleID)
	}
}

// corpusMCPFile is an MCP configuration file of the redaction corpus: the end of its path
// there, and the path, client and format it is parsed with.
type corpusMCPFile struct{ suffix, path, client, format string }

// corpusMCPFiles returns the MCP configuration files the redaction corpus may hold.
func corpusMCPFiles() []corpusMCPFile {
	return []corpusMCPFile{
		{"/dot-cursor/mcp.json", ".cursor/mcp.json", "cursor", "json"},
		{"/dot-vscode/mcp.json", ".vscode/mcp.json", "vscode", "jsonc"},
		{"/dot-codex/config.toml", ".codex/config.toml", "codex", "toml"},
		{"/dot-mcp.json", ".mcp.json", "claude-code", "json"},
	}
}

// mcpContent matches the member that holds the servers in each client's format.
var mcpContent = regexp.MustCompile(`mcpServers|mcp_servers|"servers"`)

// corpusMCPInventory returns the MCP records and the planted values of every MCP
// configuration file of the redaction corpus. A file that holds servers and is not in
// corpusMCPFiles fails the test, so that a file added to the corpus is never left out.
func corpusMCPInventory(t *testing.T) (servers []report.MCPServerRecord, values []string) {
	t.Helper()
	repo := parse.UnitInput{ID: emitUnit, Kind: "repository", OS: "linux", Mode: "local", Environment: "workstation"}
	seen, files := map[string]bool{}, 0
	err := fs.WalkDir(os.DirFS(redactionTree), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(filepath.Join(redactionTree, filepath.FromSlash(name)))
		if err != nil || !mcpContent.Match(raw) {
			return err
		}
		i := slices.IndexFunc(corpusMCPFiles(), func(f corpusMCPFile) bool { return strings.HasSuffix(name, f.suffix) })
		if i < 0 {
			t.Errorf("%s holds MCP servers and is not in corpusMCPFiles", name)
			return nil
		}
		f := corpusMCPFiles()[i]
		data, v, err := ruletest.Expand(raw, emitSeed)
		if err != nil {
			return err
		}
		p := parse.ModelMCPServers(context.Background(), repo, parse.FileInput{
			Path: f.path, Client: f.client, Scope: model.ScopeProject, Format: f.format, Size: int64(len(data)), Data: data,
		}, mcpid.Context{Home: "/home/alice", Workspace: "/work/acme"})
		recs, skipped := report.MCPInventory(p.Nodes)
		if len(recs)+len(skipped) == 0 {
			t.Errorf("%s gives no MCP server: the check proves nothing about it", name)
		}
		servers, values = append(servers, recs...), append(values, v...)
		seen[f.suffix] = true
		files++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != len(corpusMCPFiles()) {
		t.Fatalf("the redaction corpus holds only %d of the %d MCP file types", len(seen), len(corpusMCPFiles()))
	}
	if files < 5 {
		t.Fatalf("%d MCP files of the redaction corpus checked, want at least 5", files)
	}
	return servers, values
}

// TestEmitPolicyNoSecret is criterion 4 and the redaction-corpus entry of the emitted
// file (scan-engine §13.5): the secrets planted in the fixture and in every MCP file of
// the redaction corpus, found by walking the corpus, including one used as a server
// name, appear nowhere in the emitted file, not even as a run of minLeak characters.
func TestEmitPolicyNoSecret(t *testing.T) {
	in, values := fixtureInput(t)
	servers, planted := corpusMCPInventory(t)
	in.Servers, values = append(in.Servers, servers...), append(values, planted...)
	if len(values) < 20 {
		t.Fatalf("only %d planted values", len(values))
	}
	file := filepath.Join(t.TempDir(), "starter.yaml")
	if err := report.WriteEmitPolicy(context.Background(), named(file), in); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out, []byte(`"vault-env"`)) {
		t.Fatal("the redaction corpus servers are not in the policy: the check proves nothing")
	}
	for i, v := range values {
		if leak(string(out), v) {
			t.Errorf("planted value #%d leaks into the emitted policy", i+1)
		}
	}
}

// leak reports whether out holds v or a run of minLeak characters of it.
func leak(out, v string) bool {
	if len(v) < minLeak {
		return strings.Contains(out, v)
	}
	for i := 0; i+minLeak <= len(v); i++ {
		if strings.Contains(out, v[i:i+minLeak]) {
			return true
		}
	}
	return false
}

func TestLeakNegativeControl(t *testing.T) {
	if !leak("x ghp_abcdefgh y", "ghp_abcdefghijklmnop") || leak("x ghp_abc y", "ghp_abcdefghijklmnop") {
		t.Fatal("leak check is broken")
	}
}

// replayed is one corpus payload normalised to an action.
type replayed struct {
	name string
	a    action.Action
}

// hookCorpus normalises every payload of the hook corpus in a session of mode.
// Payloads that pkg/action refuses never reach a policy (the hook fails closed
// before it); they are counted and the rest must reach minReplayed.
func hookCorpus(t *testing.T, mode string) []replayed {
	t.Helper()
	var out []replayed
	refused := 0
	err := fs.WalkDir(os.DirFS(hookCorpusDir), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || path.Ext(name) != ".json" {
			return err
		}
		parts := strings.Split(name, "/")
		raw, err := os.ReadFile(filepath.Join(hookCorpusDir, filepath.FromSlash(name)))
		if err != nil {
			return err
		}
		data, _, err := ruletest.Expand(raw, emitSeed)
		if err != nil {
			return err
		}
		a, nerr := action.Normalise(parts[0], parts[1], data, action.Env{
			OS: "linux", Home: "/home/alice", Vars: map[string]string{"HOME": "/home/alice"},
			Mode: mode, ModeSource: "env_explicit", Time: &schema.ActionTime{Local: "2026-12-07T10:00:00", Weekday: "mon"},
		})
		if nerr == nil {
			out = append(out, replayed{name: name, a: a})
		} else {
			refused++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) < minReplayed {
		t.Fatalf("%d payloads replayed (%d refused), want at least %d", len(out), refused, minReplayed)
	}
	return out
}

// compile merges the documents (highest first: builtin, then the policy) and
// compiles them for a device whose workspace is the corpus repository.
func compile(t *testing.T, docs ...*policy.Document) *policy.Policy {
	t.Helper()
	var src []policy.Source
	for _, d := range docs {
		src = append(src, policy.Source{Doc: d})
	}
	e := policy.Merge(src, policy.MergeOptions{RepoTrusted: true})
	ctx := action.PathContext{OS: "linux", Home: "/home/alice"}
	roots := []string{"/home/alice/src/acme-app"}
	scopes, err := action.NewScopes(ctx, roots, []string{"~/.secruna/**", "**/.secruna/**"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.NewPolicy(e, policy.Sets{Builtin: scopes, Paths: ctx, WorkspaceRoots: roots})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func emittedDoc(t *testing.T) *policy.Document {
	t.Helper()
	in, _ := fixtureInput(t)
	data, err := report.EmitPolicy(in)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Parse(data, policy.Options{Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// TestEmitPolicyReplayNoBlocked is criterion 3 (scan-engine §13.9 "--emit-policy
// output validates and yields no Blocked"): every action of the hook corpus,
// evaluated by pkg/policy with the emitted policy, gets no blocked decision.
// Interactive sessions: an unattended session turns every ask into blocked (PR-5)
// whatever the policy says, which the generator cannot change;
// TestEmitPolicyReplayUnattended covers it. For unattended sessions this test requires that
// every blocked is such an ask and that none is enforced.
func TestEmitPolicyReplayNoBlocked(t *testing.T) {
	t.Parallel()
	p := compile(t, emittedDoc(t))
	counts, interactive := map[string]int{}, map[string]string{}
	for _, r := range hookCorpus(t, "interactive") {
		rec := policy.Evaluate(policy.Subject{Action: &r.a}, p)
		counts[rec.Decision]++
		interactive[r.name] = rec.Decision
		if rec.Decision == string(policy.DecisionBlocked) || (rec.Would != nil && rec.Would.Decision == string(policy.DecisionBlocked)) {
			t.Errorf("%s: blocked by %s", r.name, rec.RuleID)
		}
		if rec.Mode != string(policy.ModeObserve) {
			t.Errorf("%s: mode %s", r.name, rec.Mode)
		}
	}
	if counts["ask"] == 0 || counts["auto"] == 0 {
		t.Errorf("decisions %v: the replay reaches neither ask nor auto", counts)
	}
	for _, r := range hookCorpus(t, "unattended") {
		rec := policy.Evaluate(policy.Subject{Action: &r.a}, p)
		if rec.Decision == string(policy.DecisionBlocked) && (rec.Enforced || interactive[r.name] != string(policy.DecisionAsk)) {
			t.Errorf("%s: blocked by %s in an unattended session, enforced %v, interactive decision %q",
				r.name, rec.RuleID, rec.Enforced, interactive[r.name])
		}
	}
	t.Logf("decisions %v", counts)
}

// TestEmitPolicyReplayUnattended: in an unattended session the emitted policy alone gives a
// recorded blocked only where pkg/policy turned one of its asks into blocked (PR-5), never
// by a decision of the policy itself, and observe mode enforces none of them.
func TestEmitPolicyReplayUnattended(t *testing.T) {
	t.Parallel()
	p := compile(t, emittedDoc(t))
	turned := 0
	for _, r := range hookCorpus(t, "unattended") {
		rec := policy.Evaluate(policy.Subject{Action: &r.a}, p)
		if rec.Decision != string(policy.DecisionBlocked) {
			continue
		}
		turned++
		if rec.UnattendedTransform == nil || !*rec.UnattendedTransform {
			t.Errorf("%s: blocked by %s, not by the unattended transform", r.name, rec.RuleID)
		}
		if rec.Enforced {
			t.Errorf("%s: blocked is enforced in observe mode", r.name)
		}
	}
	if turned == 0 {
		t.Error("no ask was turned into blocked: the check proves nothing")
	}
}

// TestEmitPolicyReplayNothingEnforced: on top of the built-in layer, in interactive
// and unattended sessions, no action of the corpus is enforced as blocked: the
// emitted policy is in observe mode, so built-in rules observe too.
func TestEmitPolicyReplayNothingEnforced(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(builtinFixture)
	if err != nil {
		t.Fatal(err)
	}
	builtin, err := policy.Parse(raw, policy.Options{Layer: policy.LayerBuiltin})
	if err != nil {
		t.Fatal(err)
	}
	p := compile(t, builtin, emittedDoc(t))
	for _, mode := range []string{"interactive", "unattended"} {
		for _, r := range hookCorpus(t, mode) {
			rec := policy.Evaluate(policy.Subject{Action: &r.a}, p)
			if rec.Decision != string(policy.DecisionAuto) && rec.Enforced {
				t.Errorf("%s %s: %s enforced by %s", mode, r.name, rec.Decision, rec.RuleID)
			}
		}
	}
}

// TestScriptPublishTooling: publish commands of a script give program and
// sub-command only; read and local commands, comments and arguments give nothing.
func TestScriptPublishTooling(t *testing.T) {
	script, _ := emitFile(t, "scripts/deploy.sh")
	got := report.ScriptPublishTooling(emitUnit, "scripts/deploy.sh", script)
	want := `[{"unit":"github.com/acme/app","program":"npm","subcommand":"publish","sources":["scripts/deploy.sh"]},` +
		`{"unit":"github.com/acme/app","program":"terraform","subcommand":"apply","sources":["scripts/deploy.sh"]}]`
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != want {
		t.Errorf("got %s\nwant %s", b, want)
	}
}

// toolingOf returns the "<program> <sub-command>" of the records of one script.
func toolingOf(script string) []string {
	out := []string{}
	for _, p := range report.ScriptPublishTooling(emitUnit, "scripts/x.sh", []byte(script)) {
		out = append(out, strings.TrimSpace(p.Program+" "+p.Subcommand))
	}
	return out
}

// TestScriptPublishToolingMultiLine: a command that spans lines is read as one command, and
// the text of a here-document or a quoted string is data unless a shell reads it. The same
// holds, statement by statement, in a script that does not parse as a whole or is over the
// limits of pkg/classify.
func TestScriptPublishToolingMultiLine(t *testing.T) {
	const body = "kind: List\nitems: []\n"
	cases := map[string]struct {
		script string
		want   []string
	}{
		"continuation":              {"terraform \\\n  apply \\\n  -auto-approve\n", []string{"terraform apply"}},
		"continuation, CRLF":        {"terraform \\\r\n  apply\r\necho done\r\n", []string{"terraform apply"}},
		"comment ends in backslash": {"# note \\\nnpm publish\n", []string{"npm publish"}},
		"list over lines":           {"make build &&\n  npm publish\n", []string{"npm publish"}},
		"here-document header":      {"kubectl apply -f - <<EOF\n" + body + "EOF\n", []string{"kubectl apply"}},
		"tab here-document":         {"kubectl apply -f - <<-EOF\n\tkind: List\n\tEOF\n", []string{"kubectl apply"}},
		"here-document is data":     {"cat <<EOF\nterraform apply\nEOF\n", []string{}},
		"here-document for a shell": {"bash <<'EOF'\nterraform apply\nEOF\n", []string{"terraform apply"}},
		"quoted text is data":       {"echo 'usage:\nnpm publish\n'\n", []string{}},
		"function body":             {"deploy() {\n  npm \\\n    publish\n}\ndeploy\n", []string{"npm publish"}},
		"substitution":              {"url=$(\n  gh release \\\n  create v1\n)\n", []string{"gh release create"}},
		"case arm":                  {"case $1 in\nprod)\n  terraform \\\n    apply ;;\nesac\n", []string{"terraform apply"}},
	}
	// Every wrapper but the first keeps the script from being classified as a whole.
	wrappers := map[string]func(string) string{
		"whole":        func(s string) string { return s },
		"syntax error": func(s string) string { return "fi\n" + s + "done\n" },
		"many segments": func(s string) string {
			return strings.Repeat("echo step\n", 200) + s + strings.Repeat("echo step\n", 200)
		},
		"large": func(s string) string { return strings.Repeat("# filler line\n", 6000) + s },
	}
	for name, c := range cases {
		for how, wrap := range wrappers {
			if got := toolingOf(wrap(c.script)); !slices.Equal(got, c.want) {
				t.Errorf("%s, %s: got %q, want %q", name, how, got, c.want)
			}
		}
	}
}

// TestScriptPublishToolingLimits: a construct that never closes or is longer than the
// statement limit does not hide the commands after it, constructs that use up the budget do
// not hide a command on one line, and a script over the size limit gives nothing.
func TestScriptPublishToolingLimits(t *testing.T) {
	npm := []string{"npm publish"}
	for name, c := range map[string]struct {
		script string
		want   []string
	}{
		"quote never closes":        {"echo 'open\nnpm publish\n", npm},
		"block over the line limit": {"fi\nif x; then\n" + strings.Repeat("echo a\n", 300) + "npm \\\n publish\nfi\n", npm},
		"budget":                    {strings.Repeat("if x; then\n", 60000) + "npm publish\n", npm},
		"over 1 MiB":                {strings.Repeat("npm publish\n", 90000), []string{}},
		"empty":                     {"", []string{}},
		"not a script":              {"\x00\xff\xfe(((((", []string{}},
	} {
		if got := toolingOf(c.script); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

type targetCase struct {
	name string
	to   report.EmitTarget
	want error
}

// TestWriteEmitPolicyScannedUnit: a path inside a scanned unit, also through "..", a
// relative path or a symbolic link (TestWriteEmitPolicyThroughLink), is refused unless the user named it as such; an empty
// path and a root or directory that cannot be resolved are refused; a path outside every
// unit is written.
func TestWriteEmitPolicyScannedUnit(t *testing.T) {
	in, _ := fixtureInput(t)
	base := t.TempDir()
	unit, other := filepath.Join(base, "unit"), filepath.Join(base, "other")
	second := filepath.Join(base, "second")
	for _, d := range []string{filepath.Join(unit, "sub"), other, second} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	roots := []string{second, unit}
	cases := []targetCase{
		{"inside", report.EmitTarget{Path: filepath.Join(unit, "sub", "p.yaml"), UnitRoots: roots}, report.ErrEmitInUnit},
		{"root itself", report.EmitTarget{Path: filepath.Join(unit, "p.yaml"), UnitRoots: roots}, report.ErrEmitInUnit},
		{"dot-dot back in", report.EmitTarget{Path: filepath.Join(other, "..", "unit", "p.yaml"), UnitRoots: roots}, report.ErrEmitInUnit},
		{"empty root", report.EmitTarget{Path: filepath.Join(other, "e.yaml"), UnitRoots: []string{""}}, report.ErrEmitInUnit},
		{"missing root", report.EmitTarget{Path: filepath.Join(other, "m.yaml"), UnitRoots: []string{filepath.Join(base, "gone")}}, report.ErrEmitInUnit},
		{"missing directory", report.EmitTarget{Path: filepath.Join(other, "gone", "p.yaml"), UnitRoots: roots}, report.ErrEmitInUnit},
		{"empty path", report.EmitTarget{UnitRoots: roots}, report.ErrEmitInUnit},
		{"named inside", report.EmitTarget{Path: filepath.Join(unit, "named.yaml"), UnitRoots: roots, NamedInUnit: true}, nil},
		{"outside", report.EmitTarget{Path: filepath.Join(other, "p.yaml"), UnitRoots: roots}, nil},
		{"sibling prefix", report.EmitTarget{Path: filepath.Join(base, "unit2.yaml"), UnitRoots: roots}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { checkEmitTarget(t, in, c) })
	}
	t.Run("dot-dot after a link", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			return // a symbolic link needs a privilege on Windows
		}
		link := filepath.Join(other, "sublink")
		if err := os.Symlink(filepath.Join(unit, "sub"), link); err != nil {
			t.Fatal(err)
		}
		// The operating system resolves the link before "..", which leads into the unit.
		file := link + string(filepath.Separator) + ".." + string(filepath.Separator) + "dots.yaml"
		if err := report.WriteEmitPolicy(context.Background(), report.EmitTarget{Path: file, UnitRoots: roots}, in); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(unit, "dots.yaml")); !errors.Is(err, fs.ErrNotExist) {
			t.Error("the policy was written into the unit")
		}
		if _, err := os.Stat(filepath.Join(other, "dots.yaml")); err != nil {
			t.Error("the policy is not at the cleaned path")
		}
	})
	t.Run("relative inside", func(t *testing.T) {
		t.Chdir(filepath.Join(unit, "sub"))
		err := report.WriteEmitPolicy(context.Background(), report.EmitTarget{Path: "rel.yaml", UnitRoots: roots}, in)
		if !errors.Is(err, report.ErrEmitInUnit) {
			t.Fatalf("error %v, want ErrEmitInUnit", err)
		}
	})
}

// checkEmitTarget writes the policy to c.to and checks the error against c.want: a
// refused path wraps ErrEmitPolicy, is not echoed and is not written.
func checkEmitTarget(t *testing.T, in report.EmitPolicyInput, c targetCase) {
	t.Helper()
	err := report.WriteEmitPolicy(context.Background(), c.to, in)
	if (c.want == nil) != (err == nil) || !errors.Is(err, c.want) {
		t.Fatalf("error %v, want %v", err, c.want)
	}
	if c.want == nil {
		return
	}
	if !errors.Is(err, report.ErrEmitPolicy) {
		t.Errorf("error %v does not wrap ErrEmitPolicy", err)
	}
	if c.to.Path == "" {
		return
	}
	if strings.Contains(err.Error(), c.to.Path) {
		t.Error("the error echoes the path")
	}
	if _, statErr := os.Stat(c.to.Path); !errors.Is(statErr, fs.ErrNotExist) {
		t.Error("a refused path was written")
	}
}

// TestEmitPolicyLeftOut: whatever of the inventory the policy cannot hold is counted in a
// comment beside the place it is missing from, one comment per cause, and is never named.
func TestEmitPolicyLeftOut(t *testing.T) {
	t.Parallel()
	id := func(n int) string { return fmt.Sprintf("sl1:%026d", n) }
	in := report.EmitPolicyInput{Unit: emitUnit, Version: "0.2.0", ScanDate: "2026-12-07"}
	for i := range 103 {
		in.Servers = append(in.Servers, report.MCPServerRecord{Name: fmt.Sprintf("s%03d", i), Client: "cursor", Scope: "project", LaunchID: id(i)})
	}
	in.Servers = append(in.Servers,
		report.MCPServerRecord{Name: "hidden name", Client: "cursor", Scope: "project", LaunchID: id(200)},
		report.MCPServerRecord{Name: "s000", Client: "cursor", Scope: "user", LaunchID: "hidden-id"})
	tool := func(name string, readOnly bool) {
		in.Tools = append(in.Tools, report.IntrospectedTool{
			Server: "s000", LaunchID: id(0), Name: name, ReadOnlyHint: ptr(readOnly), DestructiveHint: ptr(false),
		})
	}
	for i := range 204 {
		tool(fmt.Sprintf("t%03d", i), true)
	}
	tool("hidden tool", true)
	tool("hidden writer", false) // at the default anyway: not counted
	data, err := report.EmitPolicy(in)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		"  # left out, no safe form for the name: 1 server entries\n",
		"  # left out, a policy holds at most 100 servers: 3 server names\n",
		"      # other definitions of this name without a usable launch identity: 1\n",
		"      # read-only tools left at the default, no safe form for the name: 1\n",
		"      # read-only tools left at the default, an entry holds at most 200 tools: 4\n",
	} {
		if strings.Count(text, want) != 1 {
			t.Errorf("want once: %q", want)
		}
	}
	if strings.Contains(text, "hidden") {
		t.Error("a value without a safe form was copied into the policy")
	}
	doc, err := policy.Parse(data, policy.Options{Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	if s, n := len(doc.MCP.Servers), len(doc.MCP.Servers["s000"].Tools); s != 100 || n != 200 {
		t.Errorf("%d servers and %d tools, want 100 and 200", s, n)
	}
}

// TestEmitPolicyDottedServer: a server name with a dot gets its entry with default ask, and
// pkg/policy resolves a call to it by that default, not by mcp.unlisted. The embedded test
// shorthand cannot name such a server, so the output says so in a comment.
func TestEmitPolicyDottedServer(t *testing.T) {
	in, _ := fixtureInput(t)
	id := launchOf(t, in.Servers, "tracker", model.ScopeProject)
	dotted := in.Servers[0]
	dotted.Name, dotted.LaunchID = "acme.tracker", id
	in.Servers = append(in.Servers, dotted)
	data, err := report.EmitPolicy(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `# No embedded test for the default of "acme.tracker"`) {
		t.Errorf("no note on the untested default:\n%s", data)
	}
	doc, err := policy.Parse(data, policy.Options{Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	if s := doc.MCP.Servers["acme.tracker"]; s.Identity != id || s.Default == nil || s.Default.Decision != policy.DecisionAsk {
		t.Fatalf("entry %+v", s)
	}
	p := compile(t, doc)
	for _, c := range []struct{ identity, used string }{
		{id, "mcp.acme.tracker.default"},
		{"", "mcp.unlisted"}, // without the pinned identity: unlisted, still ask
	} {
		a := action.Action{Kind: "mcp_call", NativeTool: "mcp__acme.tracker__list", Session: schema.Session{
			Mode: "interactive", ModeSource: "env_explicit",
		}, MCP: &schema.ActionMCP{
			Server: "acme.tracker", Tool: "list", Args: []byte("{}"), ServerIdentity: c.identity, IdentitySource: "client_config",
		}}
		rec := policy.Evaluate(policy.Subject{Action: &a}, p)
		if rec.Decision != string(policy.DecisionAsk) || rec.DefaultUsed != c.used {
			t.Errorf("identity %q: %s by %s, want ask by %s", c.identity, rec.Decision, rec.DefaultUsed, c.used)
		}
	}
}
