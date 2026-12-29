// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// CodeTest is the code of a failed embedded test (A.9).
const CodeTest = "POL-E050"

// The synthetic paths of the embedded tests (A.8). Scope construction still consults
// the host filesystem through action.NewScopes; see syntheticDevice.
const (
	SyntheticWorkspace = "/work/repo"
	SyntheticHome      = "/home/dev"
	syntheticTemp      = "/tmp"
	atLayout           = "2006-01-02T15:04" // local_datetime of the schema
)

// Reasons a test cannot be evaluated. The texts never carry a value of the document.
var (
	errShorthand   = errors.New("the action does not have exactly one shorthand")
	errArguments   = errors.New("the arguments cannot be written as JSON")
	errFingerprint = errors.New("the action has no canonical form for its fingerprint")
	errAt          = errors.New("at is not a valid time")
	errZone        = errors.New("the time zone of the document is not known")
	errClassify    = errors.New("the classify entries cannot be applied")
	errCompile     = errors.New("the policy cannot be compiled")
	errTestSecrets = errors.New("the secret pattern set cannot be compiled")
	errTestTool    = errors.New("the shorthand has no native tool for this client")
)

// builtinText is the built-in layer of a caller that carries none: the rules for credentials and
// for Guard's own files and device key, so that a forgotten layer does not leave them out. The
// layer of the binary has more rules; a caller that has it passes it.
const builtinText = `version: 1
name: builtin
rules:
  - {id: secrets-read, when: {kind: [file_read, file_write, shell, mcp_call], path_any_in: secrets}, then: blocked, reason: "Credential files are off limits to agents.", agent_hint: "If the task needs a credential, ask the user to provide it through an environment variable.", final: true}
  - {id: guard-files-write, when: {kind: [file_write, shell, mcp_call], path_any_in: guard, path_op: write}, then: blocked, reason: "Guard's own files are protected by Guard.", final: true}
  - {id: secrets-in-args, when: {secrets_in_args: any}, then: ask, reason: "A credential-shaped value is passed to a tool."}
  - {id: guard-keychain, when: {kind: shell, program: security, args_match: ["*com.secruna.device*"]}, then: blocked, reason: "The device key is protected by Guard.", final: true}
`

// TestOptions are what the embedded tests of a document run with besides the document.
type TestOptions struct {
	// Builtin is the document of the built-in layer, which the binary carries; nil is the default
	// layer of builtinText. A document of another layer leaves every test unevaluated.
	Builtin *Document
	// Base are the documents an overlay, a repository or a user document is tested on top of
	// (--base FILE, or the published organisation policy). A team document among them, and
	// the team document under test, takes part only where its applies_to selects the test.
	Base []Source
}

// TestResult is the outcome of one embedded test.
type TestResult struct {
	Index   int             // 1-based position in tests
	Name    string          // the name of the test, or a summary of its action
	Record  schema.Decision // the actual record; empty when the test could not be evaluated
	Failure *Diagnostic     // POL-E050; nil when the test passed
}

// RunTests runs the embedded tests of a document (A.8): each test's action is built for the
// synthetic device and evaluated against the document as its own layer, the built-in layer
// and the base documents. A test that cannot be evaluated, and a test case that holds a
// credential-shaped value, fails; nothing that is not evaluated passes. Without a document the
// result is one failure.
func RunTests(under Source, opt TestOptions) []TestResult {
	d := under.Doc
	if d == nil {
		return []TestResult{{Index: 1, Name: "no document", Failure: &Diagnostic{Code: CodeTest, Message: "test 1 (no document): cannot be evaluated"}}}
	}

	if opt.Builtin == nil && d.Layer != LayerBuiltin {
		var err error
		if opt.Builtin, err = Parse([]byte(builtinText), Options{File: "builtin", Layer: LayerBuiltin}); err != nil {
			opt.Builtin = &Document{} // of no layer: every test stays unevaluated
		}
	}

	zone, zoneErr := zoneOf(d)
	results := make([]TestResult, 0, len(d.Tests))

	for i, tc := range d.Tests {
		found := testSecrets(tc)
		res := TestResult{Index: i + 1, Name: testLabel(tc, len(found) > 0)}

		var msg string
		if zoneErr != nil {
			msg = "cannot be evaluated: " + zoneErr.Error()
		} else {
			res.Record, msg = runTest(tc, twoPerson(d, i), under, opt, zone)
		}

		if len(found) > 0 {
			msg = "the test case contains a credential-shaped value (" + strings.Join(found, ", ") + "); such cases belong in the Go test suite"
		}

		if msg != "" {
			line, column, _ := d.Position("/tests/" + strconv.Itoa(i))
			res.Failure = &Diagnostic{File: d.File, Line: line, Column: column, Code: CodeTest, Message: fmt.Sprintf("test %d (%s): %s", i+1, res.Name, msg)}
		}

		results = append(results, res)
	}

	return results
}

// twoPerson is the two_person member that the then form of test i expects, or nil when the
// expectation has none: the parsed document alone does not tell false from its absence.
func twoPerson(d *Document, i int) *bool {
	then := d.Tests[i].Expect.Then
	if then == nil {
		return nil
	}

	if _, _, set := d.Position("/tests/" + strconv.Itoa(i) + "/expect/ask/two_person"); !set && !then.Ask.TwoPerson {
		return nil
	}

	return &then.Ask.TwoPerson
}

// runTest evaluates one test and returns the record and, for a failure, the message after the
// test's name. two is the two_person member the test expects; nil is none.
func runTest(tc Test, two *bool, under Source, opt TestOptions, zone *time.Location) (schema.Decision, string) {
	if opt.Builtin != nil && opt.Builtin.Layer != LayerBuiltin {
		return schema.Decision{}, "cannot be evaluated: the built-in document is not of the built-in layer"
	}

	if tc.Expect.Decision == "" && (tc.Expect.Then == nil || tc.Expect.Then.Decision == "") {
		return schema.Decision{}, "cannot be evaluated: no expectation"
	}

	if uncompared(tc.Expect.Then) {
		return schema.Decision{}, "cannot be evaluated: the expectation has a member that is not compared"
	}

	// applies_to reads the verified teams and the repository identity only (A.2.2).
	probe := &action.Action{Repo: schema.Repo{Remote: cmp.Or(tc.Repo, action.RemoteLocal)}}
	if len(tc.Teams) > 0 {
		probe.Identity = &schema.Identity{Teams: tc.Teams}
	}

	var sources []Source
	if opt.Builtin != nil {
		sources = append(sources, Source{Doc: opt.Builtin})
	}

	for _, s := range append(slices.Clone(opt.Base), under) {
		if s.Doc != nil && (s.Doc.Layer != LayerTeam || (*Matcher)(nil).Applies(s.Doc.AppliesTo, probe)) {
			sources = append(sources, s)
		}
	}

	e := Merge(sources, MergeOptions{RepoTrusted: true})
	for _, d := range e.Diagnostics {
		if strings.HasPrefix(d.Code, "POL-E") {
			return schema.Decision{}, "cannot be evaluated: policy merge reported " + d.Code
		}
	}

	if tc.At == "" {
		tc.At = defaultAt(under.Doc)
	}

	s, err := synthetic(tc, e, zone)
	if err != nil {
		return schema.Decision{}, "cannot be evaluated: " + err.Error()
	}

	if s.Action.Fingerprint, err = action.Fingerprint(*s.Action); err != nil {
		return schema.Decision{}, "cannot be evaluated: " + errFingerprint.Error()
	}

	device, err := syntheticDevice()
	if err != nil {
		return schema.Decision{}, "cannot be evaluated: " + errCompile.Error()
	}

	actual, err := NewPolicy(e, device)
	if err != nil {
		return schema.Decision{}, "cannot be evaluated: " + errCompile.Error()
	}

	all, err := NewPolicy(allEnforced(e), device)
	if err != nil {
		return schema.Decision{}, "cannot be evaluated: " + errCompile.Error()
	}

	rec, would := Evaluate(s, actual), Evaluate(s, all)

	return rec, compare(tc.Expect, two, rec, would)
}

// allEnforced is the effective policy with every rule enforced: the policy mode, the mode of
// every layer and the mode of every rule are enforce. The documents are copied, not changed.
func allEnforced(e *Effective) *Effective {
	out := *e
	out.Mode, out.Layers = ModeEnforce, slices.Clone(e.Layers)

	enforce := func(rules []Rule) []Rule {
		rules = slices.Clone(rules)
		for i := range rules {
			rules[i].Mode = ModeEnforce
		}

		return rules
	}

	for i, l := range out.Layers {
		d := *l.Doc
		d.Rules = enforce(d.Rules)

		if d.Unattended != nil {
			u := *d.Unattended
			u.Rules, d.Unattended = enforce(u.Rules), &u
		}

		out.Layers[i].Mode, out.Layers[i].Doc = ModeEnforce, &d
	}

	return &out
}

// compare checks an expectation against the records of a test (A.8) and returns the failure
// message, or "" when the test passes. Decision, route, rule and two_person are those of
// would, the record with every rule enforced; enforced is that of rec, the record under the
// document's real modes. two is the two_person member of the then form; nil is not compared.
func compare(x Expect, two *bool, rec, would schema.Decision) string {
	var want, got []string

	pass := true
	add := func(w, g string) {
		want, got, pass = append(want, clean(w)), append(got, clean(g)), pass && w == g
	}

	decision, route := string(x.Decision), x.Route
	if x.Then != nil {
		decision = string(x.Then.Decision)
		if x.Then.Ask.Approvers != "" {
			route = "approvers:" + x.Then.Ask.Approvers
		}
	}

	if route == "" {
		add(decision, would.Decision)
	} else {
		add(decision+" "+route, strings.TrimSpace(would.Decision+" "+would.Route))
	}

	if two != nil {
		word := map[bool]string{true: "two_person", false: "not two_person"}
		add(word[*two], word[would.Ask != nil && would.Ask.TwoPerson])
	}

	if x.Rule != "" {
		add("rule "+x.Rule, "rule "+would.RuleID)
	}

	if x.Enforced != nil {
		add("enforced "+strconv.FormatBool(*x.Enforced), "enforced "+strconv.FormatBool(rec.Enforced))
	}

	if pass {
		return ""
	}

	return "expected " + strings.Join(want, ", ") + ", got " + strings.Join(got, ", ") + " decided by " + clean(would.RuleID)
}

// uncompared reports whether a then-form expectation sets a member that compare does not check:
// such an expectation is never a pass.
func uncompared(t *Then) bool {
	if t == nil {
		return false
	}

	a := t.Ask

	return t.SkipNativePrompt || a.Timeout != nil || a.Hold != nil || a.AllowSelfApproval ||
		a.OnUnreachable != "" || a.Context != "" || a.IncludeDiff || a.GrantValidity != nil
}

// zoneOf is the zone of a document's at values: its time.zone, or UTC.
func zoneOf(d *Document) (*time.Location, error) {
	if d.Time == nil || d.Time.Zone == "" {
		return time.UTC, nil
	}

	zone, err := time.LoadLocation(d.Time.Zone)
	if err != nil {
		return nil, errZone
	}

	return zone, nil
}

// syntheticGuard is the guard scope of the synthetic device (guard-classification §4.4):
// the Guard home, every .secruna directory and the hook-disabling settings files.
func syntheticGuard() []string {
	return []string{
		"~/.secruna/**", "**/.secruna/**", "~/.claude/settings.json",
		SyntheticWorkspace + "/.claude/settings.json", SyntheticWorkspace + "/.claude/settings.local.json",
	}
}

// syntheticDevice is the device data of the synthetic device for NewPolicy.
// NewScopes normalises the fixed roots using the host filesystem, including Lstat.
func syntheticDevice() (Sets, error) {
	ctx := action.PathContext{OS: "linux", Home: SyntheticHome}
	roots := []string{SyntheticWorkspace}

	scopes, err := action.NewScopes(ctx, roots, syntheticGuard())
	if err != nil {
		return Sets{}, fmt.Errorf("%w: %w", errCompile, err)
	}

	return Sets{Builtin: scopes, Paths: ctx, WorkspaceRoots: roots}, nil
}

// shorthands lists the action shorthands a test action sets, in the order of the schema.
func shorthands(a TestAction) []string {
	var kinds []string

	for _, k := range []struct{ name, value string }{
		{"shell", a.Shell}, {"read", a.Read}, {"write", a.Write}, {"mcp", a.MCP}, {"fetch", a.Fetch}, {"tool", a.Tool},
	} {
		if k.value != "" {
			kinds = append(kinds, k.name+": "+k.value)
		}
	}

	return kinds
}

// testLabel is the name of a test, or its action shorthand. When the case holds a
// credential-shaped value, neither the name nor the value is used: only the shorthand's kind.
func testLabel(tc Test, secret bool) string {
	kinds := shorthands(tc.Action)

	switch {
	case len(kinds) == 0 && (secret || tc.Name == ""):
		return "no action"
	case secret:
		kind, _, _ := strings.Cut(kinds[0], ":")
		return kind
	case tc.Name != "":
		return clean(tc.Name)
	}

	return clean(kinds[0])
}

// testSecrets returns the names of the secret patterns found in the strings of a test case, the
// keys of its arguments included, sorted and unique (A.8: such values belong in the Go test
// suite).
func testSecrets(tc Test) []string {
	values := []string{tc.Name, tc.Session, tc.Client, tc.PermissionMode, tc.At, tc.Repo, tc.Branch, tc.Cwd, tc.Action.Identity}
	values = append(values, tc.Teams...)
	values = append(values, string(tc.Expect.Decision), tc.Expect.Route, tc.Expect.Rule)
	if then := tc.Expect.Then; then != nil {
		values = append(values, string(then.Decision), then.Ask.Approvers, then.Ask.OnUnreachable, then.Ask.Context)
	}
	for _, k := range shorthands(tc.Action) {
		_, v, _ := strings.Cut(k, ": ")
		values = append(values, v)
	}
	values = append(values, argKeys(tc.Action.Args)...)

	var names []string

	for _, v := range values {
		for _, m := range secrets.Detect(v, "") {
			names = append(names, m.Pattern)
		}
	}

	for _, s := range argSecrets(tc.Action.Args, "args", secrets.Default()) {
		names = append(names, s.Pattern)
	}

	return slices.Compact(slices.Sorted(slices.Values(names)))
}

// argKeys returns the keys of MCP arguments, at any depth, in no fixed order.
func argKeys(v any) []string {
	var out []string

	switch t := v.(type) {
	case map[string]any:
		for k, item := range t {
			out = append(append(out, k), argKeys(item)...)
		}
	case []any:
		for _, item := range t {
			out = append(out, argKeys(item)...)
		}
	}

	return out
}

// argSecrets finds secrets in the string values of MCP arguments, at any depth.
func argSecrets(v any, where string, set *secrets.Set) []schema.Secret {
	var out []schema.Secret

	switch t := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			if s, ok := t[k].(string); ok {
				for _, m := range set.Detect(s, k) {
					out = append(out, schema.Secret{Pattern: m.Pattern, Where: where + "." + k})
				}

				continue
			}

			out = append(out, argSecrets(t[k], where+"."+k, set)...)
		}
	case []any:
		for i, item := range t {
			out = append(out, argSecrets(map[string]any{strconv.Itoa(i): item}, where, set)...)
		}
	}

	return out
}

// defaultAt is the evaluation time of a test without at: noon of the latest granted_at among
// the exceptions of the document under test whose dates are valid, so that the exceptions the
// test is about apply without depending on the clock; "" (the zero time) without such one.
func defaultAt(d *Document) string {
	latest := ""

	for _, x := range d.Exceptions {
		if isDate(x.GrantedAt) && isDate(x.Expires) && x.GrantedAt <= x.Expires {
			latest = max(latest, x.GrantedAt)
		}
	}

	if latest == "" {
		return ""
	}

	return latest + "T12:00"
}

// synthetic builds the subject of a test (A.8): the action of its shorthand on the synthetic
// device, with the defaults of the test keys, and the evaluation time of at in zone. Without
// at the time is the zero time, at which no time matcher holds and no exception is valid;
// runTest sets at by defaultAt first.
func synthetic(tc Test, e *Effective, zone *time.Location) (Subject, error) {
	kinds := shorthands(tc.Action)
	if len(kinds) != 1 {
		return Subject{}, errShorthand
	}
	set, err := syntheticSecrets(e.Secrets)
	if err != nil {
		return Subject{}, err
	}

	cwd := place(cmp.Or(tc.Cwd, SyntheticWorkspace), SyntheticWorkspace)
	a := &action.Action{
		Schema: "secruna.action/v1", Client: cmp.Or(tc.Client, "claude-code"), CWD: cwd, WorkspaceRoots: []string{SyntheticWorkspace},
		Session: schema.Session{Mode: cmp.Or(tc.Session, "interactive"), ModeSource: "default", ClientPermission: tc.PermissionMode},
		Repo:    schema.Repo{Root: SyntheticWorkspace, Remote: cmp.Or(tc.Repo, action.RemoteLocal), Branch: tc.Branch},
	}
	if len(tc.Teams) > 0 {
		a.Identity = &schema.Identity{Teams: tc.Teams}
	}

	s := Subject{Action: a}

	if tc.At != "" {
		at, err := time.ParseInLocation(atLayout, tc.At, zone)
		if err != nil || at.Format(atLayout) != tc.At {
			return Subject{}, errAt
		}

		s.Now = at
	}

	t := tc.Action

	switch kind, value, _ := strings.Cut(kinds[0], ": "); kind {
	case "shell":
		a.Kind, a.NativeTool = "shell", "Bash"

		var err error
		if s.Args, s.Written, err = shellAction(a, value, e); err != nil {
			return Subject{}, err
		}

		a.Secrets = found(value, "command", set)
	case "read", "write":
		a.Kind, a.NativeTool = "file_"+kind, map[string]string{"read": "Read", "write": "Write"}[kind]
		exists := kind == "read"

		if t.Exists != nil {
			exists = *t.Exists
		}

		a.Paths = []schema.PathRef{{Path: place(value, cwd), Op: kind, Source: "tool", Exists: &exists}}
	case "mcp":
		server, tool, _ := strings.Cut(value, ".")
		args := t.Args
		if args == nil {
			args = map[string]any{}
		}

		raw, err := json.Marshal(args)
		if err != nil {
			return Subject{}, errArguments
		}

		a.Kind, a.NativeTool = "mcp_call", "mcp__"+server+"__"+tool
		a.MCP = &schema.ActionMCP{
			Server: server, Tool: tool, ArgKeys: slices.Sorted(maps.Keys(args)), Args: raw,
			ServerIdentity: cmp.Or(t.Identity, pinOf(e, server)), IdentitySource: "client_config",
		}
		a.Secrets = argSecrets(args, "tool_input", set)
	case "fetch":
		a.Kind, a.NativeTool, a.Fetch = "net_fetch", "WebFetch", &schema.Fetch{URL: value, Method: "GET"}
		a.Hosts = hostOf(nil, value, "tool")
		if len(a.Hosts) == 0 {
			a.Hosts = []schema.HostRef{{Host: hostUnknown, Source: "tool"}}
		}
		a.Secrets = found(value, "url", set)
	default:
		a.Kind, a.NativeTool = "other", value
	}
	// Names follow the native mappings of guard-classification §3. A shorthand
	// without a mapped tool cannot stand in for that client's actual action.
	switch a.Client {
	case "claude-code":
	case "cursor":
		if a.Kind == "shell" {
			a.NativeTool = "Shell"
		} else if a.MCP != nil {
			a.NativeTool = "MCP:" + a.MCP.Tool
		}
	case "codex":
		switch a.Kind {
		case "file_write":
			a.NativeTool = "apply_patch"
		case "file_read", "net_fetch":
			return Subject{}, errTestTool
		}
	default:
		return Subject{}, errTestTool
	}

	return s, nil
}

// syntheticSecrets compiles the effective detection settings, including the
// custom-pattern thresholds. Invalid settings leave the test unevaluated.
// action.Normalise does not apply these settings to a real tool call (doc.go, Stated limits).
func syntheticSecrets(s Secrets) (*secrets.Set, error) {
	if len(s.Custom)+len(s.Disable)+len(s.Allow) == 0 {
		return secrets.Default(), nil
	}
	custom := make([]secrets.Custom, 0, len(s.Custom))
	for _, c := range s.Custom {
		x := secrets.Custom{Name: c.Name, Regex: c.Regex}
		if c.MinLength != nil {
			x.MinLength = *c.MinLength
		}
		if c.EntropyMin != nil {
			x.EntropyMin = float64(*c.EntropyMin) / 100
		}
		custom = append(custom, x)
	}
	set, err := secrets.NewSet(secrets.Patterns(), custom, s.Disable, s.Allow)
	if err != nil {
		return nil, errTestSecrets
	}
	return set, nil
}

// place normalises a path of a test lexically: "~" is the synthetic home, a relative path is
// below dir.
func place(p, dir string) string {
	switch {
	case p == "~" || strings.HasPrefix(p, "~/"):
		p = SyntheticHome + p[1:]
	case !strings.HasPrefix(p, "/"):
		p = dir + "/" + p
	}

	return path.Clean(p)
}

// pinOf is the identity pin of an MCP server in the highest layer that pins it; without one the
// server presents no identity.
func pinOf(e *Effective, server string) string {
	for _, l := range e.Layers {
		if l.Doc.MCP != nil && l.Doc.MCP.Servers[server].Identity != "" {
			return l.Doc.MCP.Servers[server].Identity
		}
	}

	return ""
}

// found returns the secrets in one value of the action input.
func found(value, where string, set *secrets.Set) []schema.Secret {
	var out []schema.Secret

	for _, m := range set.Detect(value, "") {
		out = append(out, schema.Secret{Pattern: m.Pattern, Where: where})
	}

	return out
}

// shellAction classifies a command line with pkg/classify for the synthetic workspace and home
// and the classify entries and classify_scope of the effective policy, and sets the shell member,
// the paths and the hosts. It returns the argument words and the program word as written per segment, or
// an error when they cannot be aligned with successfully classified segments. A segment has
// the hosts of guard-classification §7.2 and those of its URL words. Path words
// are normalised lexically; syntheticDevice's scope construction consults the filesystem.
func shellAction(a *action.Action, cmd string, e *Effective) ([][]string, []string, error) {
	table, err := e.ClassifyTable()
	if err != nil {
		return nil, nil, err
	}

	device, err := syntheticDevice()
	if err != nil {
		return nil, nil, err
	}

	extra, err := e.ClassifyScope.Resolve(syntheticDir)
	if err != nil {
		return nil, nil, err
	}

	c := classify.Classify(cmd, extra.Extend(classify.Scope{
		Roots: []string{SyntheticWorkspace, syntheticTemp}, Writable: []string{syntheticTemp}, Home: SyntheticHome, Cwd: a.CWD,
		InScope: device.Builtin.InScope,
	}), table)

	sh := &schema.ActionShell{Command: cmd, Dialect: c.Dialect, Class: string(c.Class), Tags: c.Tags, Programs: c.Programs, ParseError: c.ParseError}
	a.Shell, a.PathsUnresolved = sh, c.ParseError != ""
	args, written, hosts := segmentArgs(cmd, c.Segments, table, originOf(a.Repo.Remote))
	if c.ParseError == "" && args == nil {
		return nil, nil, errClassify
	}

	for i, r := range c.Segments {
		depth := r.Depth
		seg := schema.Segment{
			Program: r.Program, Subcommand: r.Subcommand, Class: string(r.Class), Tags: r.Tags, Rule: r.Rule, CWD: r.Cwd,
			Wrappers: r.Wrappers, Depth: &depth, Paths: []schema.PathRef{}, Hosts: []schema.HostRef{},
		}

		for _, p := range r.Paths {
			if p.Path == "" {
				a.PathsUnresolved = true
				continue
			}

			exists := p.Exists
			seg.Paths = append(seg.Paths, schema.PathRef{Path: p.Path, Op: p.Op, Source: p.Source, Exists: &exists})
		}

		if args != nil {
			for _, h := range hosts[i] {
				seg.Hosts = append(seg.Hosts, schema.HostRef(h))
			}

			for _, w := range args[i] {
				seg.Hosts = hostOf(seg.Hosts, w, "url")
			}
		}

		if slices.Contains(r.Tags, classify.TagNetwork) && len(seg.Hosts) == 0 {
			seg.Hosts = append(seg.Hosts, schema.HostRef{Host: hostUnknown})
		}

		sh.Segments, a.Paths = append(sh.Segments, seg), append(a.Paths, seg.Paths...)
		for _, h := range seg.Hosts {
			if !slices.Contains(a.Hosts, h) {
				a.Hosts = append(a.Hosts, h)
			}
		}
	}

	return args, written, nil
}

// originOf is the git configuration of a synthetic repository: its identity is the remote
// origin. Without an identity, and with one that is no plain word, there is no configuration.
func originOf(repo string) classify.GitInfo {
	if repo == "" || strings.ContainsAny(repo, "<>\"#;\\") || strings.ContainsFunc(repo, func(r rune) bool { return r <= ' ' }) {
		return classify.GitInfo{}
	}

	return classify.GitInfo{Config: "[remote \"origin\"]\n\turl = https://" + repo + "\n"}
}

// segmentArgs returns the argument words, the program word as written and the hosts of each
// classified segment, taken from the same unwrapping, or nil when the unwrapped segments do not
// line up with the classified ones. git describes the repository of the working directory.
func segmentArgs(cmd string, segs []classify.SegmentResult, table *classify.Table, git classify.GitInfo) ([][]string, []string, [][]classify.HostRef) {
	var (
		flat  []classify.Effective
		hosts [][]classify.HostRef
		text  func(string, int) bool
		walk  func([]classify.Effective, int, *[]classify.NetMatch) bool
	)

	text = func(cmd string, offset int) bool {
		effs, err := classify.Unwrap(cmd)
		if err != nil {
			return false
		}

		nets, err := table.NetworkCommand(cmd, git)

		return err == nil && walk(effs, offset, &nets)
	}

	// nets are the verdicts of the text being walked that are not yet used, in the same order.
	walk = func(list []classify.Effective, offset int, nets *[]classify.NetMatch) bool {
		for _, x := range list {
			if len(*nets) == 0 || len(flat) >= classify.MaxSegments || x.Depth+offset > classify.MaxDepth {
				return false
			}
			flat, hosts, *nets = append(flat, x), append(hosts, (*nets)[0].Hosts), (*nets)[1:]
			if len(x.Inner) > 0 {
				if !walk(x.Inner, offset, nets) {
					return false
				}
			} else if x.Form == classify.FormShellStdin {
				// Classify adds literal stdin bodies separately from Unwrap.Inner.
				body := ""
				for _, r := range x.Source.Redirs {
					body = cmp.Or(r.Body, body)
				}
				if !text(body, x.Depth+offset+1) {
					return false
				}
			}
		}
		return true
	}

	if !text(cmd, 0) || len(flat) != len(segs) {
		return nil, nil, nil
	}

	args, written := make([][]string, len(flat)), make([]string, len(flat))
	for i, x := range flat {
		if x.Program != segs[i].Program {
			return nil, nil, nil
		}

		args[i], written[i] = x.Args, x.Word
	}

	return args, written, hosts
}

// hostOf adds the host of a URL word of a network scheme to hosts, with the default port of
// its scheme when the URL has none (guard-classification §7, URL forms only). A host that
// hosts has with the same scheme and port is not repeated.
func hostOf(hosts []schema.HostRef, word, source string) []schema.HostRef {
	u, err := url.Parse(word)
	if err != nil || u.Host == "" {
		return hosts
	}

	standard, known := map[string]int{"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21, "ssh": 22, "git": 9418}[u.Scheme]
	if !known {
		return hosts
	}

	ref := schema.HostRef{Host: hostUnknown}
	if host, ok := classify.NormaliseHost(u.Hostname()); ok {
		ref = schema.HostRef{Host: host, Scheme: u.Scheme, Port: standard, Source: source}
		if port, err := strconv.Atoi(u.Port()); err == nil && port >= 1 && port <= 65535 {
			ref.Port = port
		}
	}

	if slices.ContainsFunc(hosts, func(h schema.HostRef) bool {
		return h.Host == ref.Host && h.Scheme == ref.Scheme && h.Port == ref.Port
	}) {
		return hosts
	}

	return append(hosts, ref)
}
