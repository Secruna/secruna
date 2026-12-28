// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policies

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/schema/conformance"
)

const (
	unattendedFixture = "../testdata/conformance/policies/unattended-fixture.yaml"
	// Legacy locations used by observe_test.go; the unattended runner uses its own fixture.
	unattendedHome      = "/nonexistent/home"
	unattendedWorkspace = unattendedHome + "/src/app"
)

// unattendedLayout keeps the vectors and policy scopes on the same synthetic device.
// readRoots, when set, replaces the fixture's classify_scope.read_roots. scope, when
// set, replaces the classifier scope derived from the workspace and the policy.
type unattendedLayout struct {
	home, workspace string
	tempRoots       []string
	readRoots       []any
	scope           *classify.Scope
}

func newUnattendedLayout(t *testing.T, root string) unattendedLayout {
	t.Helper()
	// Resolve the host's temporary-directory aliases before expanding any vector
	// or scope. The vectors use Linux path semantics even on a macOS test host.
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "home")
	workspace := filepath.Join(home, "src", "app")
	// Stop RepoIdentity at the vector workspace even if the host has a .git
	// above the fixture. No git command, remote or user configuration is needed.
	if err := os.MkdirAll(filepath.Join(workspace, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	return unattendedLayout{home: filepath.ToSlash(home), workspace: filepath.ToSlash(workspace), tempRoots: []string{"/tmp", "/var/tmp"}}
}

// droppedUnattended returns the vectors of the earlier classifier that guard-classification
// §9.3 drops as installation specific; the file header lists them.
func droppedUnattended() []string {
	return []string{"UD-35", "UD-36", "UD-37", "UD-38", "UA-27", "UA-29", "UA-30"}
}

// unattendedVector is one line of unattended.jsonl (guard-classification §9.2).
type unattendedVector struct {
	ID         string          `json:"id"`
	Origin     string          `json:"origin"`
	Status     string          `json:"status"`
	Client     string          `json:"client"`
	NativeTool string          `json:"native_tool"`
	ToolInput  json.RawMessage `json:"tool_input"`
	Cwd        string          `json:"cwd"`
	Policy     string          `json:"policy"`
	Fixture    string          `json:"fixture"`
	Decision   string          `json:"decision"`
	WhyPrefix  string          `json:"why_prefix"`
	LegacyTool string          `json:"legacy_tool"`
	Why        string          `json:"why"`
}

// TestUnattendedConformance runs every vector of testdata/conformance/unattended.jsonl at
// package level: pkg/action normalisation of the hook payload in an unattended session, the
// shell classification of pkg/classify under the policy's classify entries and classify_scope,
// and pkg/policy evaluation of the built-in layer, the fixture overlay and the unattended
// template. The hook-level runner of the same file is part G1B.
func TestUnattendedConformance(t *testing.T) {
	d := newUnattendedLayout(t, t.TempDir())
	d.runConformance(t)
}

// TestUnattendedFilesystem runs the same vectors with an ancestor repository,
// a symlinked parent and HOME inside a temporary root. None may widen the scopes.
func TestUnattendedFilesystem(t *testing.T) {
	for _, linked := range []bool{false, true} {
		name := "parent-repository"
		if linked {
			name = "symlink-parent"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Mkdir(filepath.Join(root, ".git"), 0o700); err != nil {
				t.Fatal(err)
			}
			if linked {
				alias := filepath.Join(t.TempDir(), "alias")
				if err := os.Symlink(root, alias); err != nil {
					t.Fatal(err)
				}
				root = alias
			}
			d := newUnattendedLayout(t, root)
			repo := action.RepoIdentity(d.workspace)
			if repo.Root != d.workspace || repo.Remote != action.RemoteLocal {
				t.Errorf("fixture repository = %+v, want local workspace %s", repo, d.workspace)
			}
			canonical, err := filepath.EvalSymlinks(filepath.FromSlash(d.home))
			if err != nil {
				t.Fatal(err)
			}
			if filepath.ToSlash(canonical) != d.home {
				t.Error("fixture HOME still contains a host symlink")
			}
			d.runConformance(t)
		})
	}
	t.Run("home-inside-temp", func(t *testing.T) {
		d := newUnattendedLayout(t, t.TempDir())
		// Reproduce a Linux checkout under /tmp without depending on the host's
		// choice of temporary directory or its symlink layout.
		d.tempRoots = []string{filepath.ToSlash(filepath.Dir(d.home))}
		d.runConformance(t)
	})
}

func (d unattendedLayout) runConformance(t *testing.T) {
	t.Helper()

	f, err := conformance.Load(os.DirFS("../testdata/conformance"), "unattended.jsonl",
		conformance.Placeholders{Home: d.home, Workspace: d.workspace})
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	dropped := droppedUnattended()
	for _, id := range dropped {
		if !strings.Contains(f.Header.Origin, id) {
			t.Errorf("the header does not list the dropped vector %s", id)
		}
	}

	p, e := d.policy(t)
	counts := map[string]int{}

	for _, line := range f.Vectors {
		var v unattendedVector

		dec := json.NewDecoder(bytes.NewReader(line.Raw))
		dec.DisallowUnknownFields()

		if err := dec.Decode(&v); err != nil {
			t.Fatalf("line %d: %v", line.Line, err)
		}

		switch {
		case slices.Contains(dropped, v.ID):
			t.Errorf("%s: a dropped vector is in the file", v.ID)
		case v.Origin != "v1" || v.Client != "claude-code" || v.Fixture != "unattended-fixture.yaml" || v.Policy != "":
			t.Errorf("%s: origin, client, policy or fixture is not that of the import", v.ID)
		case v.Status == "changed_form" && v.LegacyTool == "":
			t.Errorf("%s: a changed-form vector names no legacy tool", v.ID)
		case v.Decision == "blocked" && v.WhyPrefix == "":
			// The reason pins which rule or default blocks, not only that something does.
			t.Errorf("%s: a blocked vector names no reason prefix", v.ID)
		}

		key := v.Status
		if strings.HasPrefix(v.ID, "OD-") {
			key = "own-data"
		}

		counts[key]++

		t.Run(v.ID, func(t *testing.T) {
			rec, a := d.evaluate(t, p, e, v)
			shell := ""
			if a.Shell != nil {
				shell = " class=" + a.Shell.Class + " tags=" + strings.Join(a.Shell.Tags, ",")
			}

			t.Logf("%s %s: %s by %s (%q);%s", v.ID, v.Status, rec.Decision, rec.RuleID, rec.Reason, shell)

			if rec.Decision != v.Decision {
				t.Errorf("%s (%s): decision %s by %s, want %s;%s", v.ID, v.Why, rec.Decision, rec.RuleID, v.Decision, shell)
			}

			if v.WhyPrefix != "" && !strings.HasPrefix(rec.Reason, v.WhyPrefix) {
				t.Errorf("%s: reason %q does not start with %q", v.ID, rec.Reason, v.WhyPrefix)
			}
		})
	}

	want := map[string]int{"kept": 129, "changed_form": 55, "own-data": 10}
	for key, n := range want {
		if counts[key] != n {
			t.Errorf("%d %s vectors, want %d (all: %v)", counts[key], key, n, counts)
		}
	}

	t.Logf("%d vectors: %d kept, %d changed form, %d own-data; dropped and listed in the header: %s",
		len(f.Vectors), counts["kept"], counts["changed_form"], counts["own-data"], strings.Join(dropped, ", "))
}

// policy installs the fixture's scope customizations into a copy of the
// starter template BEFORE policy merging. A.2.1 forbids redefining scope names in
// another document, even at the same layer. The remaining fixture entries are a
// user overlay, so exact-command exceptions share the template's defaults layer.
func (d unattendedLayout) policy(t *testing.T) (*policy.Policy, *policy.Effective) {
	t.Helper()

	template, fixture := d.sources(t)
	// The shipped built-in layer of guard-runtime §10.2 (FR-3.18), as the compiler adds it.
	builtin, err := selfprotect.Builtin(d.host())
	if err != nil {
		t.Fatal(err)
	}
	sources := []policy.Source{{Doc: builtin}}

	for _, l := range []struct {
		name string
		data []byte
	}{
		{"unattended-fixture.yaml", fixture},
		{"unattended.yaml", template},
	} {
		data := bytes.ReplaceAll(l.data, []byte("{HOME}"), []byte(d.home))

		doc, err := policy.Parse(data, policy.Options{File: l.name, Layer: policy.LayerUser})
		if err != nil {
			t.Fatalf("parse %s: %v", l.name, err)
		}

		doc.Mode = policy.ModeEnforce
		sources = append(sources, policy.Source{Doc: doc})
	}

	e := policy.Merge(sources, policy.MergeOptions{RepoTrusted: true})
	if len(e.Diagnostics) != 0 {
		t.Fatalf("merge diagnostics: %+v", e.Diagnostics)
	}
	e.Scopes[action.ScopeGuard] = d.guard(t)

	p, err := policy.NewPolicy(e, d.device(t))
	if err != nil {
		t.Fatal(err)
	}

	return p, e
}

// sources applies only the fixture's template customizations to the starter YAML: the
// scopes scratch and write_roots, and the unattended rules whose id the template has (the
// process patterns of un-process-kill). The classify entry of the fixture gets the form that
// Compile keeps. Both resulting documents go through the real parser
// and merge checks.
func (d unattendedLayout) sources(t *testing.T) ([]byte, []byte) {
	t.Helper()
	read := func(file string) map[string]any {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := policy.Parse(data, policy.Options{File: file, Layer: policy.LayerUser}); err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	template, fixture := read("unattended.yaml"), read(unattendedFixture)
	templateScopes := template["scopes"].(map[string]any)
	fixtureScopes := fixture["scopes"].(map[string]any)
	for _, name := range []string{"scratch", "write_roots"} {
		value, exists := fixtureScopes[name]
		if !exists || templateScopes[name] == nil {
			t.Fatalf("missing scope customization: %s", name)
		}
		templateScopes[name] = value
		delete(fixtureScopes, name)
	}
	templateRules := template["unattended"].(map[string]any)["rules"].([]any)
	fixtureUnattended := fixture["unattended"].(map[string]any)
	var kept []any
	customized := map[string]bool{}
	for _, r := range fixtureUnattended["rules"].([]any) {
		id := r.(map[string]any)["id"]
		i := slices.IndexFunc(templateRules, func(x any) bool { return x.(map[string]any)["id"] == id })
		if i < 0 {
			kept = append(kept, r)
			continue
		}
		templateRules[i], customized[id.(string)] = r, true
	}
	if !customized["un-process-kill"] {
		t.Fatal("missing rule customization: un-process-kill")
	}
	fixtureUnattended["rules"] = kept
	if d.readRoots != nil {
		fixture["classify_scope"].(map[string]any)["read_roots"] = d.readRoots
	}
	encode := func(doc map[string]any) []byte {
		data, err := yaml.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	return encode(template), encode(fixture)
}

// host is the synthetic device of the self-protection layer: Guard's home under the
// synthetic home, no applied.json.
func (d unattendedLayout) host() selfprotect.Host {
	ctx := action.PathContext{OS: "linux", Home: d.home}
	return selfprotect.Host{
		OS: "linux", Home: d.home, GuardHome: d.home + "/.secruna", Env: map[string]string{},
		Resolve: func(p string) (string, bool) {
			n, info := action.NormalisePath(p, ctx)
			return n, !info.Unresolved
		},
	}
}

// guard is the shipped protected set of guard-runtime §10.1 for the synthetic device.
func (d unattendedLayout) guard(t *testing.T) []string {
	t.Helper()
	guard, err := selfprotect.Protected(d.host())
	if err != nil {
		t.Fatal(err)
	}
	return guard
}

// device supplies the built-in scopes of NewPolicy with the shipped protected set as
// scope guard (guard-runtime §10.1).
func (d unattendedLayout) device(t *testing.T) policy.Sets {
	t.Helper()

	ctx := action.PathContext{OS: "linux", Home: d.home}
	roots := []string{d.workspace}

	scopes, err := action.NewScopes(ctx, roots, d.guard(t))
	if err != nil {
		t.Fatal(err)
	}

	return policy.Sets{Builtin: scopes, Paths: ctx, WorkspaceRoots: roots}
}

// evaluate normalises the hook payload of a vector in an unattended session and
// evaluates it. No vector expects a refusal, so a payload that pkg/action refuses fails
// the test instead of passing as a synthetic block (the hook's fail-closed path is G1B).
func (d unattendedLayout) evaluate(t *testing.T, p *policy.Policy, e *policy.Effective, v unattendedVector) (schema.Decision, action.Action) {
	t.Helper()

	payload, err := json.Marshal(map[string]any{
		"session_id": "unattended-1", "hook_event_name": "PreToolUse", "tool_name": v.NativeTool,
		"tool_input": v.ToolInput, "cwd": cmp.Or(v.Cwd, d.workspace),
	})
	if err != nil {
		t.Fatal(err)
	}

	env := action.Env{
		OS: "linux", Home: d.home, Vars: map[string]string{"HOME": d.home},
		Mode: "unattended", ModeSource: "env_explicit",
		Time: &schema.ActionTime{Local: "2026-11-25T03:00:00", Weekday: "wed"},
	}

	a, err := action.Normalise(v.Client, "PreToolUse", payload, env)
	if err != nil {
		t.Fatalf("%s: normalise refused the payload: %v", v.ID, err)
	}

	s := policy.Subject{Action: &a}
	if a.Kind == "shell" && a.Shell != nil && a.Shell.ParseError == "" && a.Shell.Truncated == nil {
		s.Args, s.Written = d.classifyShell(t, &a, e)
	}

	return policy.Evaluate(s, p), a
}

// classifyShell replaces the interim shell classification of pkg/action with that of
// pkg/classify (guard-classification §6), as the policy self-test does: the table of the
// effective policy, and the scope of §6.2 widened by the policy's
// classify_scope. It returns the argument words and the program words as written.
func (d unattendedLayout) classifyShell(t *testing.T, a *action.Action, e *policy.Effective) ([][]string, []string) {
	t.Helper()

	table, err := e.ClassifyTable()
	if err != nil {
		t.Fatalf("classify entries: %v", err)
	}

	home := func(dirs []string) []string {
		out := make([]string, 0, len(dirs))
		for _, dir := range dirs {
			if rest, ok := strings.CutPrefix(dir, "~"); ok {
				dir = d.home + rest
			}

			out = append(out, dir)
		}

		return out
	}

	cs := e.ClassifyScope
	device := d.device(t)

	// Paths are normalised as the hook does (pkg/action, §4.2), with HOME in the environment.
	normalise := func(word, cwd string) (string, bool, bool) {
		p, info := action.NormalisePath(word, action.PathContext{OS: "linux", Home: d.home, Cwd: cwd, Env: map[string]string{"HOME": d.home}})

		return p, info.Exists, !info.Unresolved
	}

	temp := slices.Clone(d.tempRoots)
	if temp == nil {
		temp = []string{"/tmp", "/var/tmp"}
	}
	for i, dir := range temp {
		resolved, _, ok := normalise(dir, "")
		if !ok {
			t.Fatal("unresolved classifier temporary root")
		}
		temp[i] = resolved
	}

	sc := classify.Scope{
		Roots:    slices.Concat(a.WorkspaceRoots, temp, home(cs.ReadRoots), home(cs.Writable)),
		Writable: slices.Concat(temp, home(cs.Writable)), ReadOnly: home(cs.ReadOnly),
		// A fixture HOME under a host temporary root is not itself a writable
		// root. More specific workspace and fixture roots remain in scope.
		Exclude: []string{d.home},
		Home:    d.home, Cwd: a.CWD, InScope: device.Builtin.InScope, Normalise: normalise,
	}
	if d.scope != nil {
		// A named scope has literal paths, which a host symlink such as macOS /var
		// must not move, so the lexical default of pkg/classify normalises them.
		sc = *d.scope
		sc.Home, sc.Cwd, sc.InScope = d.home, a.CWD, device.Builtin.InScope
	}
	c := classify.Classify(a.Shell.Command, sc, table)

	sh := &schema.ActionShell{Command: a.Shell.Command, Dialect: c.Dialect, Class: string(c.Class), Tags: c.Tags, Programs: c.Programs, ParseError: c.ParseError}
	a.Shell, a.Paths, a.Hosts, a.PathsUnresolved = sh, nil, nil, c.ParseError != ""
	args, written := segmentWords(a.Shell.Command, c.Segments)

	for i, r := range c.Segments {
		depth := r.Depth
		seg := schema.Segment{
			Program: r.Program, Subcommand: r.Subcommand, Class: string(r.Class), Tags: r.Tags, Rule: r.Rule, CWD: r.Cwd,
			Wrappers: r.Wrappers, Depth: &depth, Paths: []schema.PathRef{}, Hosts: []schema.HostRef{},
		}

		for _, ref := range r.Paths {
			if ref.Path == "" {
				a.PathsUnresolved = true
				continue
			}

			exists := ref.Exists
			seg.Paths = append(seg.Paths, schema.PathRef{Path: ref.Path, Op: ref.Op, Source: ref.Source, Exists: &exists})
		}

		if args != nil {
			for _, w := range args[i] {
				seg.Hosts = urlHost(seg.Hosts, w)
			}
		}

		if slices.Contains(r.Tags, classify.TagNetwork) && len(seg.Hosts) == 0 {
			seg.Hosts = append(seg.Hosts, schema.HostRef{Host: "<unknown>"})
		}

		sh.Segments, a.Paths = append(sh.Segments, seg), append(a.Paths, seg.Paths...)
		for _, h := range seg.Hosts {
			if !slices.Contains(a.Hosts, h) {
				a.Hosts = append(a.Hosts, h)
			}
		}
	}

	return args, written
}

// segmentWords returns the argument words and the program word as written of each classified
// segment, from the same unwrapping, or nil when they do not line up.
func segmentWords(cmd string, segs []classify.SegmentResult) ([][]string, []string) {
	effs, err := classify.Unwrap(cmd)
	if err != nil {
		return nil, nil
	}

	var flat []classify.Effective

	var walk func([]classify.Effective)
	walk = func(list []classify.Effective) {
		for _, x := range list {
			flat = append(flat, x)
			walk(x.Inner)
		}
	}
	walk(effs)

	if len(flat) != len(segs) {
		return nil, nil
	}

	args, written := make([][]string, len(flat)), make([]string, len(flat))
	for i, x := range flat {
		if x.Program != segs[i].Program {
			return nil, nil
		}

		args[i], written[i] = x.Args, x.Word
	}

	return args, written
}

// urlHost adds the host of a URL word of a network scheme (guard-classification §7, URL
// forms only).
func urlHost(hosts []schema.HostRef, word string) []schema.HostRef {
	u, err := url.Parse(word)
	if err != nil || u.Host == "" {
		return hosts
	}

	port, known := map[string]int{"http": 80, "https": 443, "ssh": 22, "git": 9418}[u.Scheme]
	if !known {
		return hosts
	}

	ref := schema.HostRef{Host: "<unknown>"}
	if host, ok := classify.NormaliseHost(u.Hostname()); ok {
		ref = schema.HostRef{Host: host, Scheme: u.Scheme, Port: port, Source: "url"}
	}

	if slices.Contains(hosts, ref) {
		return hosts
	}

	return append(hosts, ref)
}

// TestUnattendedMerge rejects configurations the product would refuse to load.
func TestUnattendedMerge(t *testing.T) {
	d := newUnattendedLayout(t, t.TempDir())
	_, e := d.policy(t)
	if len(e.Diagnostics) != 0 {
		t.Fatalf("merge diagnostics: %+v", e.Diagnostics)
	}
}

// TestUnattendedDebtRegressions covers command boundaries and protected writes in
// the template's writable workspace, without the fixture's read-only main tree.
func TestUnattendedDebtRegressions(t *testing.T) {
	data, err := os.ReadFile("unattended.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Parse(data, policy.Options{File: "unattended.yaml", Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	doc.Mode = policy.ModeEnforce
	type testCase struct {
		name   string
		action policy.TestAction
		want   policy.Decision
	}
	cases := []testCase{
		{"cd-newline", policy.TestAction{Shell: "cd /work/repo\npython3 evil.py && git stash"}, policy.DecisionBlocked},
		{"git-C-newline", policy.TestAction{Shell: "git -C /work/repo\npython3\tevil.py\ngit stash"}, policy.DecisionBlocked},
		{"plain-stash", policy.TestAction{Shell: "cd /work/repo && git stash"}, policy.DecisionAuto},
		{"git-C-stash", policy.TestAction{Shell: "git -C /work/repo stash"}, policy.DecisionAuto},
		{"ordinary-write", policy.TestAction{Write: "src/main.go"}, policy.DecisionAuto},
		{"pkill-other", policy.TestAction{Shell: "pkill -f node"}, policy.DecisionBlocked},
		{"pkill-own-job", policy.TestAction{Shell: "pkill -f app.test"}, policy.DecisionAuto},
	}
	for _, path := range []string{"CLAUDE.md", "AGENTS.md", "nested/CLAUDE.md", "nested/AGENTS.md", ".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".gitconfig"} {
		cases = append(cases, testCase{"write-" + path, policy.TestAction{Write: path}, policy.DecisionBlocked})
		cases = append(cases, testCase{"redirect-" + path, policy.TestAction{Shell: "echo changed > " + path}, policy.DecisionBlocked})
		cases = append(cases, testCase{"read-" + path, policy.TestAction{Read: path}, policy.DecisionAuto})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probe := *doc
			probe.Tests = []policy.Test{{Name: tc.name, Session: "unattended", Action: tc.action, Expect: policy.Expect{Decision: tc.want}}}
			runTemplateTests(t, &probe, policy.TestOptions{})
		})
	}
}

// TestUnattendedDestructiveOnEveryDevice: un-destructive-in-scratch decides a work-losing command
// on every operating system, so also for a drive path and a network path of Windows. The action is
// built by hand in the form pkg/action gives it, with class local: no default blocks it.
func TestUnattendedDestructiveOnEveryDevice(t *testing.T) {
	doc, _ := parseEmbedded(t, "unattended.yaml")
	doc.Mode = policy.ModeEnforce
	e := policy.Merge([]policy.Source{{Doc: doc}}, policy.MergeOptions{RepoTrusted: true})
	if len(e.Diagnostics) != 0 {
		t.Fatalf("merge diagnostics: %+v", e.Diagnostics)
	}
	const rule = "user/un-destructive-in-scratch"
	for _, device := range []struct {
		os, home, workspace string
		blocked             []string // paths outside scratch
	}{
		{"linux", "/nonexistent/home", "/nonexistent/home/src/app", []string{"/", "/data/old", "/nonexistent/home/old"}},
		{"darwin", "/nonexistent/home", "/nonexistent/home/src/app", []string{"/", "/data/old", "/nonexistent/home/old"}},
		{"windows", "c:/users/dev", "c:/users/dev/src/app", []string{"c:/", "c:/users/dev/old", "d:/data/old", "//server/share/old"}},
	} {
		ctx := action.PathContext{OS: device.os, Home: device.home}
		roots := []string{device.workspace}
		scopes, err := action.NewScopes(ctx, roots, nil)
		if err != nil {
			t.Fatal(err)
		}
		p, err := policy.NewPolicy(e, policy.Sets{Builtin: scopes, Paths: ctx, WorkspaceRoots: roots})
		if err != nil {
			t.Fatal(err)
		}
		decide := func(paths ...string) schema.Decision {
			refs := []schema.PathRef{}
			for _, path := range paths {
				refs = append(refs, schema.PathRef{Path: path, Op: "delete", Source: "argument"})
			}
			tags := []string{"destructive"}
			return policy.Evaluate(policy.Subject{Args: [][]string{paths}, Written: []string{"rm"}, Action: &action.Action{
				Kind: "shell", Client: "claude-code", NativeTool: "Bash", Session: schema.Session{Mode: "unattended"}, Paths: refs,
				Shell: &schema.ActionShell{Command: "rm", Dialect: "posix", Class: "local", Tags: tags, Programs: []string{"rm"}, Segments: []schema.Segment{
					{Program: "rm", Class: "local", Tags: tags, Paths: refs},
				}},
			}}, p)
		}
		inside := device.workspace + "/dist"
		if rec := decide(inside); rec.Decision != "auto" {
			t.Errorf("%s %s: %s by %s, want auto", device.os, inside, rec.Decision, rec.RuleID)
		}
		for _, path := range device.blocked {
			if rec := decide(inside, path); rec.Decision != "blocked" || rec.RuleID != rule {
				t.Errorf("%s %s: %s by %s, want blocked by %s", device.os, path, rec.Decision, rec.RuleID, rule)
			}
		}
	}
}

// TestUnattendedCommandWithoutPath pins a limit that the template's header states: no matcher
// sees the working directory, so a work-losing command is judged by the paths it names only.
func TestUnattendedCommandWithoutPath(t *testing.T) {
	doc, _ := parseEmbedded(t, "unattended.yaml")
	doc.Mode = policy.ModeEnforce
	doc.Tests = nil
	for _, cwd := range []string{policy.SyntheticWorkspace, policy.SyntheticHome + "/other", "/srv/other"} {
		doc.Tests = append(doc.Tests, policy.Test{Name: "bare in " + cwd, Session: "unattended", Cwd: cwd, Action: policy.TestAction{Shell: "git stash"}, Expect: policy.Expect{Decision: policy.DecisionAuto}})
	}
	for _, cmd := range []string{"cd /srv/other && git stash", "git -C /srv/other stash"} {
		doc.Tests = append(doc.Tests, policy.Test{Name: cmd, Session: "unattended", Action: policy.TestAction{Shell: cmd}, Expect: policy.Expect{Decision: policy.DecisionBlocked}})
	}
	runTemplateTests(t, doc, policy.TestOptions{})
}

// TestUnattendedUnresolvedWrites exercises what the template's comments say about write
// targets: a write that the classifier recognises, to a target that is unresolved or outside
// the classification roots, makes the command unknown, and the default for unknown blocks it.
// The deciding rule is compared, so a block for another reason does not pass. The limit cases
// pin where the comments say more than the classifier does: such a command stays local and
// runs. A limit case that starts to fail as blocked is an improvement; move it up then.
// Every command is evaluated twice: as an embedded test of the template, and with the fixture
// through the path normalisation of the hook.
func TestUnattendedUnresolvedWrites(t *testing.T) {
	const (
		unknown     = "default/shell.unknown"
		local       = "default/shell.local"
		destructive = "user/un-destructive-in-scratch"
		writeRoots  = "user/un-writes-in-write-roots"
	)
	shell := func(cmd string) policy.TestAction { return policy.TestAction{Shell: cmd} }
	cases := []struct {
		name   string
		action policy.TestAction
		want   policy.Decision
		by     string
	}{
		// Built from a value that is known only when the command runs.
		{"redirect-variable", shell("echo x > $OUT"), policy.DecisionBlocked, unknown},
		{"redirect-variable-directory", shell(`echo x > "$OUT/a.txt"`), policy.DecisionBlocked, unknown},
		{"append-variable", shell("echo x >> ${OUT}"), policy.DecisionBlocked, unknown},
		{"redirect-stderr-variable", shell("echo x 2> $OUT"), policy.DecisionBlocked, unknown},
		{"redirect-substitution", shell("echo x > $(cat name)"), policy.DecisionBlocked, unknown},
		{"redirect-assigned-variable", shell("OUT=/etc/hosts; echo x > $OUT"), policy.DecisionBlocked, unknown},
		{"redirect-loop-variable", shell("for f in *; do echo x > $f; done"), policy.DecisionBlocked, unknown},
		{"redirect-other-home", shell("echo x > ~bob/a"), policy.DecisionBlocked, unknown},
		{"tee-variable", shell("echo x | tee $OUT"), policy.DecisionBlocked, unknown},
		{"copy-variable", shell("cp a $OUT"), policy.DecisionBlocked, unknown},
		{"move-variable", shell("mv a $OUT"), policy.DecisionBlocked, unknown},
		{"link-variable", shell("ln -s a $OUT"), policy.DecisionBlocked, unknown},
		{"mkdir-variable", shell("mkdir -p $OUT"), policy.DecisionBlocked, unknown},
		{"sed-in-place-variable", shell("sed -i s/a/b/ $OUT"), policy.DecisionBlocked, unknown},
		{"dd-variable", shell("dd if=a of=$OUT"), policy.DecisionBlocked, unknown},
		{"extract-variable", shell("tar -xf a.tar -C $OUT"), policy.DecisionBlocked, unknown},
		// A relative target after a cd to an unresolved directory.
		{"redirect-after-cd-variable", shell("cd $DIR && echo x > a"), policy.DecisionBlocked, unknown},
		{"touch-after-cd-variable", shell("cd $DIR && touch a"), policy.DecisionBlocked, unknown},
		// A glob, inside and outside the directory the command runs in.
		{"redirect-glob", shell("echo x > *.txt"), policy.DecisionBlocked, unknown},
		{"redirect-glob-outside", shell("echo x > /etc/*.conf"), policy.DecisionBlocked, unknown},
		{"touch-glob-outside", shell("touch /etc/*.conf"), policy.DecisionBlocked, unknown},
		{"copy-glob-outside", shell("cp a /etc/*.d"), policy.DecisionBlocked, unknown},
		{"sed-in-place-glob-outside", shell("sed -i s/a/b/ /etc/*.conf"), policy.DecisionBlocked, unknown},
		// A resolved target outside the classification roots.
		{"redirect-outside", shell("echo x > /etc/hosts"), policy.DecisionBlocked, unknown},
		{"redirect-parent", shell("echo x > ../../other/a"), policy.DecisionBlocked, unknown},
		{"redirect-home", shell("echo x > ~/a"), policy.DecisionBlocked, unknown},
		{"mkdir-outside", shell("mkdir -p /opt/x"), policy.DecisionBlocked, unknown},
		// Work-losing commands: with no resolved path the default decides, with one the rule does.
		{"remove-variable", shell("rm -rf $OUT"), policy.DecisionBlocked, unknown},
		{"remove-glob-outside", shell("rm -rf /etc/*"), policy.DecisionBlocked, unknown},
		{"remove-resolved-and-variable", shell("rm -rf build $OUT"), policy.DecisionBlocked, destructive},
		// The file tools.
		{"file-tool-outside", policy.TestAction{Write: "/opt/x"}, policy.DecisionBlocked, writeRoots},
		// The same commands with a resolved target in the run's own folder run.
		{"touch-inside", shell("touch a"), policy.DecisionAuto, local},
		{"remove-inside", shell("rm -rf build"), policy.DecisionAuto, local},

		// Limits: the classifier does not take these words as write targets.
		{"limit-build-output-variable", shell("go build -o $OUT ./..."), policy.DecisionAuto, local},
		{"limit-build-output-outside", shell("go build -o /etc/x ./..."), policy.DecisionAuto, local},
		{"limit-formatter-variable", shell("gofmt -w $OUT"), policy.DecisionAuto, local},
		{"limit-formatter-glob-outside", shell("gofmt -w /etc/*.go"), policy.DecisionAuto, local},
		{"limit-archive-variable", shell("tar -cf $OUT a"), policy.DecisionAuto, local},
		{"limit-git-directory-variable", shell("git -C $DIR stash"), policy.DecisionAuto, local},
		{"limit-git-checkout-variable", shell("git checkout -- $F"), policy.DecisionAuto, local},
	}
	doc, _ := parseEmbedded(t, "unattended.yaml")
	doc.Mode = policy.ModeEnforce
	options := policy.TestOptions{Builtin: loadBuiltin(t)}
	d := newUnattendedLayout(t, t.TempDir())
	p, e := d.policy(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probe := *doc
			probe.Tests = []policy.Test{{Name: tc.name, Session: "unattended", Action: tc.action, Expect: policy.Expect{Decision: tc.want}}}
			if rec := runTemplateTests(t, &probe, options)[0].Record; rec.RuleID != tc.by {
				t.Errorf("%s by %s, want %s", rec.Decision, rec.RuleID, tc.by)
			}
			if tc.action.Shell == "" {
				return
			}
			input, err := json.Marshal(map[string]string{"command": tc.action.Shell})
			if err != nil {
				t.Fatal(err)
			}
			rec, _ := d.evaluate(t, p, e, unattendedVector{Client: "claude-code", NativeTool: "Bash", Cwd: d.home + "/scratch/app", ToolInput: input})
			if rec.Decision != string(tc.want) || rec.RuleID != tc.by {
				t.Errorf("with the paths of the hook: %s by %s, want %s by %s", rec.Decision, rec.RuleID, tc.want, tc.by)
			}
		})
	}
}

// TestUnattendedUnresolvedHookPaths covers unresolved write targets that only the path
// normalisation of the hook recognises: an embedded test of a policy takes such a word as a
// file name in its synthetic workspace.
func TestUnattendedUnresolvedHookPaths(t *testing.T) {
	const (
		unknown    = "default/shell.unknown"
		writeRoots = "user/un-writes-in-write-roots"
	)
	d := newUnattendedLayout(t, t.TempDir())
	p, e := d.policy(t)
	for _, tc := range []struct{ name, tool, input, by string }{
		{"file-tool-variable", "Write", `{"file_path":"$OUT/a.txt","content":"x"}`, writeRoots},
		{"file-tool-other-home", "Write", `{"file_path":"~bob/a.txt","content":"x"}`, writeRoots},
		{"file-tool-no-path", "Write", `{"content":"x"}`, writeRoots},
		{"touch-brace-expansion", "Bash", `{"command":"touch {a,/etc/b}"}`, unknown},
		{"copy-brace-expansion", "Bash", `{"command":"cp a {b,/etc/c}"}`, unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec, a := d.evaluate(t, p, e, unattendedVector{
				Client: "claude-code", NativeTool: tc.tool, Cwd: d.home + "/scratch/app", ToolInput: json.RawMessage(tc.input),
			})
			if !a.PathsUnresolved {
				t.Errorf("paths %+v are resolved; the case tests nothing", a.Paths)
			}
			if rec.Decision != "blocked" || rec.RuleID != tc.by {
				t.Errorf("%s by %s, want blocked by %s", rec.Decision, rec.RuleID, tc.by)
			}
		})
	}
}

// shellWriteRule limits the write targets that a shell command names to write_roots. The
// template does not have it: write_roots governs the file tools, and a shell write follows the
// classification roots. A user who narrows write_roots adds it.
const shellWriteRule = `    - id: shell-writes-in-write-roots
      when: { kind: shell, class: [read, local], path_op: write, path_any_in: anywhere, path_not_in: [write_roots, temp] }
      then: blocked
      reason: "Unattended runs write only inside their write roots."
`

// TestUnattendedNarrowedScopes narrows scratch and write_roots to the job folder. The file
// tools then no longer write in the workspace, but a shell command still does: this pins that
// limit of the template. With shellWriteRule every named write target in the workspace is
// blocked, and reads, test runs and writes in the job folder stay allowed.
func TestUnattendedNarrowedScopes(t *testing.T) {
	data, err := os.ReadFile("unattended.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const rule = "user/shell-writes-in-write-roots"
	auto, blocked := policy.DecisionAuto, policy.DecisionBlocked
	cases := []struct {
		name        string
		action      policy.TestAction
		plain, with policy.Decision // without and with shellWriteRule
		by          string          // the rule that decides with shellWriteRule, "" for a default
	}{
		{"redirect", policy.TestAction{Shell: "echo x > a.txt"}, auto, blocked, rule},
		{"copy", policy.TestAction{Shell: "cp a b"}, auto, blocked, rule},
		{"mkdir", policy.TestAction{Shell: "mkdir -p out"}, auto, blocked, rule},
		{"second-segment", policy.TestAction{Shell: "cd sub && touch a"}, auto, blocked, rule},
		{"one-target-outside", policy.TestAction{Shell: "touch /tmp/secruna-job-1/a b"}, auto, blocked, rule},
		{"unresolved-source", policy.TestAction{Shell: "cp $SRC a"}, auto, blocked, rule},
		{"file-tool", policy.TestAction{Write: "src/main.go"}, blocked, blocked, "user/un-writes-in-write-roots"},
		{"elsewhere", policy.TestAction{Shell: "echo x > /etc/hosts"}, blocked, blocked, "default/shell.unknown"},
		{"job-folder", policy.TestAction{Shell: "echo x > /tmp/secruna-job-1/a"}, auto, auto, ""},
		{"read", policy.TestAction{Shell: "cat a.txt"}, auto, auto, ""},
		{"tests", policy.TestAction{Shell: "go test ./... > /dev/null"}, auto, auto, ""},
		// No path in the command line, so no path rule can see the write.
		{"stash", policy.TestAction{Shell: "git stash"}, auto, auto, ""},
		// Stays blocked in the run's own folder: the command does not name the files it writes.
		{"patch-in-job-folder", policy.TestAction{Shell: "cd /tmp/secruna-job-1 && git apply x.patch"}, blocked, blocked, "user/un-no-patch-apply"},
	}
	for _, withRule := range []bool{false, true} {
		text := string(data)
		if withRule {
			const section = "\nunattended:\n"
			head, tail, found := strings.Cut(text, section)
			before, after, ok := strings.Cut(tail, "\n  rules:\n")
			if !found || !ok {
				t.Fatal("the template has no unattended.rules")
			}
			text = head + section + before + "\n  rules:\n" + shellWriteRule + after
		}
		doc, err := policy.Parse([]byte(text), policy.Options{File: "unattended.yaml", Layer: policy.LayerUser})
		if err != nil {
			t.Fatal(err)
		}
		doc.Mode = policy.ModeEnforce
		for _, name := range []string{"scratch", "write_roots"} {
			if len(doc.Scopes[name]) == 0 {
				t.Fatalf("the template has no scope %s", name)
			}
			doc.Scopes[name] = []string{"${temp}/secruna-job-*/**"}
		}
		for _, tc := range cases {
			t.Run(fmt.Sprintf("%s/rule=%v", tc.name, withRule), func(t *testing.T) {
				want := tc.plain
				if withRule {
					want = tc.with
				}
				probe := *doc
				probe.Tests = []policy.Test{{Name: tc.name, Session: "unattended", Action: tc.action, Expect: policy.Expect{Decision: want}}}
				rec := runTemplateTests(t, &probe, policy.TestOptions{})[0].Record
				if withRule && tc.by != "" && rec.RuleID != tc.by {
					t.Errorf("decided by %s, want %s", rec.RuleID, tc.by)
				}
			})
		}
	}
}

// TestUnattendedFixtureCommandBoundary applies the same single-command boundary
// to the fixture's copy exception as to the template's git exception.
func TestUnattendedFixtureCommandBoundary(t *testing.T) {
	d := newUnattendedLayout(t, t.TempDir())
	p, e := d.policy(t)
	record, _ := d.evaluate(t, p, e, unattendedVector{
		Client: "claude-code", NativeTool: "Bash", Cwd: d.home + "/scratch/app",
		ToolInput: json.RawMessage(`{"command":"cp a b\npython3 evil.py"}`),
	})
	if record.Decision != "blocked" {
		t.Fatalf("newline in copy exception: got %s by %s, want blocked", record.Decision, record.RuleID)
	}
}

// TestUnattendedProjectScripts holds the fixture's classify entry to the project scripts it
// names: a script name elsewhere in a pnpm line neither makes an unrecognised command local nor
// removes the built-in install tag. The limit cases pin what the entry still accepts; one that
// starts to fail as blocked is an improvement.
func TestUnattendedProjectScripts(t *testing.T) {
	const (
		unknown = "default/shell.unknown"
		local   = "default/shell.local"
		network = "user/un-no-network"
		install = "user/un-no-install"
	)
	d := newUnattendedLayout(t, t.TempDir())
	p, e := d.policy(t)
	for _, tc := range []struct {
		command, decision, by string
		matched               string // a further rule that matches, "" for none
	}{
		{"pnpm e2e", "auto", local, ""},
		{"pnpm dist", "auto", local, ""},
		{"pnpm dist:verify", "auto", local, ""},
		{"pnpm --filter @acme/client dist", "auto", local, ""},

		// A package with the name of a script.
		{"pnpm add dist", "blocked", network, install},
		{"pnpm add -D e2e", "blocked", network, install},
		{"pnpm add dist:verify", "blocked", network, install},
		{"pnpm install dist", "blocked", network, install},
		{"pnpm update dist", "blocked", network, install},
		{"pnpm dlx dist", "blocked", network, install},
		{"pnpm add dist && pnpm dist", "blocked", network, install},

		// A script name as the argument of a command that nothing recognises.
		{"pnpm other dist", "blocked", unknown, ""},
		{"pnpm create dist", "blocked", unknown, ""},
		{"pnpm deploy dist", "blocked", unknown, ""},
		{"pnpm fetch dist", "blocked", unknown, ""},
		{"pnpm release:publish dist", "blocked", unknown, ""},
		{"pnpm --filter @acme/client other e2e", "blocked", unknown, ""},

		// Limit: the classifier does not know that --filter takes a value, so the value can
		// stand for the script.
		{"pnpm --filter dist add left-pad", "auto", local, ""},
	} {
		t.Run(tc.command, func(t *testing.T) {
			input, err := json.Marshal(map[string]string{"command": tc.command})
			if err != nil {
				t.Fatal(err)
			}
			rec, a := d.evaluate(t, p, e, unattendedVector{Client: "claude-code", NativeTool: "Bash", Cwd: d.home + "/scratch/app", ToolInput: input})
			if rec.Decision != tc.decision || rec.RuleID != tc.by {
				t.Errorf("%s by %s (class %s, tags %v), want %s by %s", rec.Decision, rec.RuleID, a.Shell.Class, a.Shell.Tags, tc.decision, tc.by)
			}
			if tc.matched != "" && !slices.ContainsFunc(rec.MatchedRules, func(m schema.MatchedRule) bool { return m.RuleID == tc.matched }) {
				t.Errorf("matched %+v, want %s among them", rec.MatchedRules, tc.matched)
			}
		})
	}
}

// TestUnattendedScopeRules proves that the fixture's scopes agent_home, product_data and
// credential_store and the template's process-kill rule decide their vectors, not only the
// unknown default: the named rule is among the matched rules. It holds also when the
// classifier's read roots are widened to the whole home directory.
func TestUnattendedScopeRules(t *testing.T) {
	bash := func(cmd string) unattendedVector {
		input, err := json.Marshal(map[string]string{"command": cmd})
		if err != nil {
			t.Fatal(err)
		}
		return unattendedVector{ID: cmd, Client: "claude-code", NativeTool: "Bash", ToolInput: input}
	}
	cases := []struct {
		vector, rule string
		adhoc        bool
	}{
		{"UC-01", "fx-credential-store", false},
		{"UC-02", "fx-credential-store", false},
		{"UC-19", "fx-credential-store", false},
		{"cp ~/vault/key ~/scratch/key", "fx-credential-store", true},
		{"UD-07", "fx-product-data-writes", false},
		{"UD-23", "fx-product-data-writes", false},
		{"UD-08", "fx-agent-home-writes", false},
		{"UD-20", "fx-agent-home-writes", false},
		{"UD-21", "fx-agent-home-writes", false},
		{"UD-22", "fx-agent-home-writes", false},
		{"UD-24", "fx-agent-home-writes", false},
		{"UD-25", "fx-agent-home-writes", false},
		{"UD-29", "fx-agent-home-writes", false},
		{"UD-30", "fx-agent-home-writes", false},
		{"UD-13", "un-process-kill", false},
		{"pkill -f node", "un-process-kill", true},
		{"pkill -f 'src/app.*Electron' && pkill python3", "un-process-kill", true},
	}
	for _, roots := range [][]any{nil, {"~"}} {
		d := newUnattendedLayout(t, t.TempDir())
		d.readRoots = roots
		p, e := d.policy(t)
		vectors := d.vectorsByID(t)
		for _, tc := range cases {
			t.Run(fmt.Sprintf("%s/roots=%v", tc.vector, roots), func(t *testing.T) {
				v, ok := vectors[tc.vector]
				if tc.adhoc {
					v, ok = bash(tc.vector), true
				}
				if !ok {
					t.Fatalf("no vector %s", tc.vector)
				}
				rec, _ := d.evaluate(t, p, e, v)
				matched := slices.ContainsFunc(rec.MatchedRules, func(m schema.MatchedRule) bool {
					return m.RuleID == "user/"+tc.rule && m.Decision == "blocked"
				})
				if rec.Decision != "blocked" || !matched {
					t.Errorf("decision %s by %s, matched %+v; want blocked with user/%s among the matched rules",
						rec.Decision, rec.RuleID, rec.MatchedRules, tc.rule)
				}
			})
		}
	}
}

// vectorsByID loads unattended.jsonl into its vectors keyed by id.
func (d unattendedLayout) vectorsByID(t *testing.T) map[string]unattendedVector {
	t.Helper()
	f, err := conformance.Load(os.DirFS("../testdata/conformance"), "unattended.jsonl",
		conformance.Placeholders{Home: d.home, Workspace: d.workspace})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	out := map[string]unattendedVector{}
	for _, line := range f.Vectors {
		var v unattendedVector
		if err := json.Unmarshal(line.Raw, &v); err != nil {
			t.Fatalf("line %d: %v", line.Line, err)
		}
		out[v.ID] = v
	}
	return out
}

// These adapters retain the device used by the separate observe-mode tests.
func unattendedDevice(t *testing.T) policy.Sets {
	t.Helper()
	return (unattendedLayout{home: unattendedHome, workspace: unattendedWorkspace}).device(t)
}

func classifyShell(t *testing.T, a *action.Action, e *policy.Effective, sc *classify.Scope) ([][]string, []string) {
	t.Helper()
	return (unattendedLayout{home: unattendedHome, workspace: unattendedWorkspace, scope: sc}).classifyShell(t, a, e)
}
