// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/secrets"
)

const acme = "github.com/acme/app"

// token assembles the n-th credential-shaped test value from parts, so that
// the repository holds no contiguous credential-shaped literal.
func token(n int) string {
	const body = "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx"
	n %= len(body)
	return strings.Join([]string{"gh", "p_", body[n:], body[:n]}, "")
}

// scn501Rule returns a copy of the built-in rule SCN-501, which a test may
// change.
func scn501Rule(t *testing.T) *rules.Rule {
	t.Helper()
	const id = "SCN-501"
	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(r *rules.Rule) bool { return r.ID == id })
	if i < 0 {
		t.Fatalf("%s is not in the catalogue", id)
	}
	r := *all[i]
	return &r
}

// member and the values string, []any and []member are an ordered JSON
// document, which render writes with a chosen indentation and line ending.
type member struct {
	k string
	v any
}

func render(v any, indent, nl string) string {
	var b strings.Builder
	write(&b, v, indent, nl, 0)
	return b.String() + nl
}

func write(b *strings.Builder, v any, indent, nl string, depth int) {
	brk := func(d int) {
		if indent != "" {
			b.WriteString(nl + strings.Repeat(indent, d))
		}
	}
	switch v := v.(type) {
	case string:
		b.WriteString(strconv.Quote(v))
	case []any:
		b.WriteString("[")
		for i, it := range v {
			if i > 0 {
				b.WriteString(", ")
			}
			write(b, it, indent, nl, depth+1)
		}
		b.WriteString("]")
	case []member:
		b.WriteString("{")
		for i, m := range v {
			if i > 0 {
				b.WriteString(",")
			}
			brk(depth + 1)
			b.WriteString(strconv.Quote(m.k) + ": ")
			write(b, m.v, indent, nl, depth+1)
		}
		brk(depth)
		b.WriteString("}")
	}
}

// value converts a parsed JSON node into a model value with its location.
func value(n *parse.Node, key string) model.Value {
	loc := model.Loc{Line: n.Start.Line, Col: n.Start.Column, Offset: n.StartOffset, End: n.EndOffset}
	switch n.Kind {
	case parse.KindString:
		return model.NewString(n.String, key, loc)
	case parse.KindBool:
		return model.NewBool(n.Bool, loc)
	case parse.KindArray:
		items := make([]model.Value, len(n.Elements))
		for i, e := range n.Elements {
			items[i] = value(e, "")
		}
		return model.NewList(items, loc)
	case parse.KindObject:
		ms := make([]model.Member, len(n.Members))
		for i, m := range n.Members {
			ms[i] = model.Member{Key: m.Name, Value: value(m.Value, m.Name)}
		}
		return model.NewMap(ms, loc)
	case parse.KindNull, parse.KindNumber:
	}
	return model.NewNull(loc)
}

// mcpRaws does what the model builder and stage 4 will do for one MCP
// configuration file: it parses the file that discovery reports as file,
// builds one mcp_server node per entry with the source locations of the
// parse tree, evaluates r and pairs every hit with the origin of its node.
// The engine gets no checkout directory: file is all it knows of the path.
func mcpRaws(t *testing.T, r *rules.Rule, file, data string) []Raw {
	t.Helper()
	tree, diags := parse.JSONC(t.Context(), parse.Input{Unit: acme, Path: file, Data: []byte(data)})
	if tree == nil || len(diags) > 0 {
		t.Fatalf("the file does not parse: %d diagnostics", len(diags))
	}
	servers := tree.Lookup("/mcpServers")
	if servers == nil {
		t.Fatal("the file has no mcpServers")
	}
	var nodes []model.Node
	origins := map[string]Origin{}
	for _, s := range servers.Members {
		obj := value(s.Value, s.Name)
		nodes = append(nodes, model.Node{
			Kind: "mcp_server", Unit: acme, File: file, Scope: model.ScopeProject, Client: "claude-code",
			GitTracked: model.NewBool(true, model.Loc{}),
			Fields:     append([]model.Member{{Key: "name", Value: model.NewString(s.Name, "", model.Loc{})}}, obj.Members()...),
		})
		origins[s.Name] = Origin{Base: []Segment{{Name: "mcpServers"}, {Name: s.Name}}, Loc: obj.Loc(), Source: []byte(data)}
	}
	var raws []Raw
	for _, h := range rules.Evaluate(r, rules.Unit{Nodes: nodes}).Hits {
		name, _ := h.Node.Root().Get("name")
		s, _ := name.Str()
		raws = append(raws, Raw{Hit: h, Origin: origins[s]})
	}
	return raws
}

// skeletonDoc is the walking-skeleton .mcp.json: one literal token, one
// reference.
func skeletonDoc(secret string) []member {
	server := func(env string) []member {
		return []member{
			{"command", "npx"},
			{"args", []any{"-y", "@example/github-mcp"}},
			{"env", []member{{"GITHUB_TOKEN", env}}},
		}
	}
	return []member{{"mcpServers", []member{
		{"github-literal", server(secret)},
		{"github-reference", server("${GITHUB_TOKEN}")},
	}}}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// windows reports whether out holds any run of n consecutive characters of s.
func windows(out, s string, n int) bool {
	for i := 0; i+n <= len(s); i++ {
		if strings.Contains(out, s[i:i+n]) {
			return true
		}
	}
	return false
}

// TestBuildSCN501Finding builds the finding of the walking-skeleton file and
// checks every field of the record (scan-engine §5.1, FR-1.6).
func TestBuildSCN501Finding(t *testing.T) {
	t.Parallel()
	r := scn501Rule(t)
	tok := token(0)
	data := render(skeletonDoc(tok), "  ", "\n")
	got, err := Build(r, mcpRaws(t, r, ".mcp.json", data))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("findings = %d, want 1", len(got))
	}
	tracked := true
	// Where the value starts in the rendered file: the line that holds the
	// token and the column of its opening quote, both counted from 1.
	wantLine, wantCol := 0, 0
	for i, l := range strings.Split(data, "\n") {
		if c := strings.Index(l, `"`+tok); c >= 0 {
			wantLine, wantCol = i+1, c+1
		}
	}
	// The end is the position after the closing quote (exclusive, as in SARIF).
	wantEndCol := wantCol + len(tok) + 2
	if wantLine != 7 {
		t.Fatalf("the token is on line %d of the fixture, want 7", wantLine)
	}
	want := Finding{
		ID:          skeletonID,
		RuleID:      "SCN-501",
		RuleVersion: 1,
		Severity:    "high", // the rule default: severity cases are not evaluated here
		Confidence:  "high",
		Title:       "Hard-coded secret in MCP server configuration",
		Message:     `MCP server "github-literal" (claude-code) has a literal credential in env.GITHUB_TOKEN: looks like github_token (ghp_…, 32 characters).`,
		Target:      "mcp",
		ASI:         []string{"ASI03"},
		Unit:        acme,
		Client:      "claude-code",
		Location: Location{
			Path: ".mcp.json", StartLine: wantLine, StartColumn: wantCol, EndLine: wantLine, EndColumn: wantEndCol,
			Key: "/mcpServers/github-literal/env/GITHUB_TOKEN", KeyFormat: "json_pointer",
		},
		Scope:      "project",
		GitTracked: &tracked,
		Evidence: map[string]any{
			"server": "github-literal", "client": "claude-code", "field": "env.GITHUB_TOKEN", "git_tracked": true,
			"secret": secrets.Summary{Pattern: "github_token", Prefix4: "ghp_", Length: 32, SHA256Prefix: sha256Hex(tok)[:8]},
		},
		Remediation: r.Remediation,
		References: []string{
			"https://blog.gitguardian.com/ai-coding-agents-credential-security",
			"https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026-pr",
		},
		Fingerprint: skeletonFingerprint,
	}
	if !reflect.DeepEqual(got[0], want) {
		t.Errorf("finding:\n got %+v\nwant %+v", got[0], want)
	}
}

// The fingerprint and id of the skeleton finding, computed with
// fingerprint_ref.py: fingerprint("SCN-501", ".mcp.json",
// "key:/mcpServers/github-literal/env/GITHUB_TOKEN") and finding_id of unit
// github.com/acme/app.
const (
	skeletonFingerprint = "sha256:2b5241d824bad6c728de46c9c1a77b6d1d0b5688fdc167352d30c57ec820a8c3"
	skeletonID          = "f_479d2d8964bf"
)

// TestFindingEvidenceHoldsOnlyTheSummary proves acceptance criterion 3: the
// evidence of the finding holds prefix4, length and sha256_8 and no other
// part of the value, and nor does any other field of the record (FR-1.8).
func TestFindingEvidenceHoldsOnlyTheSummary(t *testing.T) {
	t.Parallel()
	r := scn501Rule(t)
	tok := token(0)
	got, err := Build(r, mcpRaws(t, r, ".mcp.json", render(skeletonDoc(tok), "  ", "\n")))
	if err != nil || len(got) != 1 {
		t.Fatalf("Build() = %d findings, %v; want 1", len(got), err)
	}
	digest := sha256Hex(tok)
	raw, err := json.Marshal(got[0].Evidence["secret"])
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"pattern":"github_token","prefix4":"ghp_","length":32,"sha256_8":"` + digest[:8] + `"}`; string(raw) != want {
		t.Errorf("evidence.secret = %s, want %s", raw, want)
	}
	whole, err := json.Marshal(got[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{string(whole), fmt.Sprintf("%v %+v %#v", got[0], got[0], got[0])} {
		if windows(out, tok, 5) {
			t.Errorf("the finding holds more than 4 consecutive characters of the value: %s", out)
		}
		if windows(out, digest, 9) {
			t.Errorf("the finding holds more than 8 consecutive characters of the digest: %s", out)
		}
	}
}

// TestBuildWorkedExamples builds the two SCN-501 rows of the table of
// scan-engine §5.5 from a file: the env key (row 1) and the second literal
// of one args array, which is numbered #1 (row 4).
func TestBuildWorkedExamples(t *testing.T) {
	t.Parallel()
	r := scn501Rule(t)
	doc := []member{{"mcpServers", []member{{"linear", []member{
		{"command", "npx"},
		{"args", []any{"-y", "@example/linear-mcp", token(1), token(2)}},
		{"env", []member{{"LINEAR_API_KEY", token(0)}}},
	}}}}}
	got, err := Build(r, mcpRaws(t, r, ".mcp.json", render(doc, "\t", "\n")))
	if err != nil {
		t.Fatal(err)
	}
	type row struct{ key, fingerprint, id string }
	want := []row{
		{"/mcpServers/linear/env/LINEAR_API_KEY", worked[0][1], worked[0][2]},
		{"/mcpServers/linear/args/2", "sha256:" + sha256Hex(`{"anchor":"key:/mcpServers/linear/args/*","discriminator":"","path":".mcp.json","rule_id":"SCN-501","v":1}`), ""},
		{"/mcpServers/linear/args/3", worked[3][1], worked[3][2]},
	}
	if len(got) != len(want) {
		t.Fatalf("findings = %d, want %d", len(got), len(want))
	}
	for i, w := range want {
		if w.id == "" {
			w.id = findingID(acme, w.fingerprint)
		}
		if g := (row{got[i].Location.Key, got[i].Fingerprint, got[i].ID}); g != w {
			t.Errorf("finding %d = %+v, want %+v", i, g, w)
		}
	}
}

// lineRule is a rule over the lines of a shell profile, as SCN-702 will be.
func lineRule() *rules.Rule {
	return &rules.Rule{
		ID: "SCN-702", Version: 1, Title: "t", Target: "agent", Confidence: "medium",
		Severity: rules.Severity{Default: "medium"},
		Report:   rules.Report{Message: "Line of {{file}} sets a credential.", Evidence: map[string]rules.Evidence{"file": {From: "path:/file"}}},
	}
}

func lineRaw(line string) Raw {
	n := model.Node{Kind: "profile_line", Unit: "user", File: "~/.zshrc", Scope: model.ScopeUser, Client: "shell"}
	return Raw{
		Hit:    rules.Hit{Node: n, Value: n.Root()},
		Origin: Origin{KeyFormat: KeyLine, Line: line, Loc: model.Loc{Line: 14, Col: 1}},
	}
}

// TestBuildLineAndFileAnchors covers the two anchors without a key: the
// normalised snippet of a line-based file, in which the secret is replaced
// before hashing, and file: for a subject without a key.
func TestBuildLineAndFileAnchors(t *testing.T) {
	t.Parallel()
	// The fingerprint of the vector line-secret-span, whose snippet is
	// "export API_TOKEN=<secret>".
	const wantLine = "sha256:5dd98952dfb598b0aa4d98224b7d0bcd24b875847aa090c1531e8ece39601709"
	for name, line := range map[string]string{
		"literal":             "export API_TOKEN=" + token(0),
		"rotated, re-spaced":  "\texport   API_TOKEN=" + token(7) + "  \r",
		"another line number": "export API_TOKEN=" + token(3),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			raw := lineRaw(line)
			if name == "another line number" {
				raw.Origin.Loc.Line = 99
			}
			got, err := Build(lineRule(), []Raw{raw})
			if err != nil || len(got) != 1 {
				t.Fatalf("Build() = %d findings, %v; want 1", len(got), err)
			}
			f := got[0]
			if f.Fingerprint != wantLine || f.ID != findingID("user", wantLine) {
				t.Errorf("fingerprint, id = %s, %s; want %s, %s", f.Fingerprint, f.ID, wantLine, findingID("user", wantLine))
			}
			want := Location{Path: "~/.zshrc", StartLine: raw.Origin.Loc.Line, StartColumn: 1, KeyFormat: "line"}
			if f.Location != want {
				t.Errorf("location = %+v, want %+v", f.Location, want)
			}
			if f.Message != "Line of ~/.zshrc sets a credential." || f.GitTracked != nil {
				t.Errorf("message, git_tracked = %q, %v", f.Message, f.GitTracked)
			}
		})
	}
	t.Run("two equal lines are numbered", func(t *testing.T) {
		t.Parallel()
		got, err := Build(lineRule(), []Raw{lineRaw("export API_TOKEN=" + token(0)), lineRaw("export API_TOKEN=" + token(1))})
		if err != nil || len(got) != 2 {
			t.Fatalf("Build() = %d findings, %v; want 2", len(got), err)
		}
		if got[0].Fingerprint != wantLine || got[1].Fingerprint == wantLine || got[0].ID == got[1].ID {
			t.Errorf("fingerprints = %s, %s", got[0].Fingerprint, got[1].Fingerprint)
		}
	})
	t.Run("file anchor", func(t *testing.T) {
		t.Parallel()
		raw := lineRaw("")
		raw.Origin = Origin{}
		got, err := Build(lineRule(), []Raw{raw})
		if err != nil || len(got) != 1 {
			t.Fatalf("Build() = %d findings, %v; want 1", len(got), err)
		}
		want := "sha256:" + sha256Hex(`{"anchor":"file:","discriminator":"","path":"~/.zshrc","rule_id":"SCN-702","v":1}`)
		if got[0].Fingerprint != want || got[0].Location != (Location{Path: "~/.zshrc"}) {
			t.Errorf("fingerprint, location = %s, %+v; want %s", got[0].Fingerprint, got[0].Location, want)
		}
	})
}

// TestBuildBranchEvidence: from branch is the name of the branch that
// matched (scan-engine §4.4), in the evidence and in the message; a hit
// of a single selector has no branch, so the field is "", as rules.Plan.Fields
// makes it (TestBranchEvidence holds the engine to that parity).
func TestBuildBranchEvidence(t *testing.T) {
	t.Parallel()
	r := lineRule()
	r.Report.Message = "Category {{category}}."
	r.Report.Evidence = map[string]rules.Evidence{"category": {From: "branch"}}
	for _, tc := range []struct{ branch, message string }{
		{"downloader", "Category downloader."},
		{"all-shell", "Category all-shell."},
		{"", "Category ."},
	} {
		raw := lineRaw("")
		raw.Origin = Origin{}
		raw.Branch = tc.branch
		got, err := Build(r, []Raw{raw})
		if err != nil || len(got) != 1 {
			t.Fatalf("%q: Build() = %d findings, %v; want 1", tc.branch, len(got), err)
		}
		var want any = tc.branch
		if got[0].Message != tc.message || got[0].Evidence["category"] != want {
			t.Errorf("%q: message, evidence = %q, %v; want %q, %v", tc.branch, got[0].Message, got[0].Evidence["category"], tc.message, want)
		}
	}
}

// TestBuildDiscriminatorAndEvidenceFunctions covers the rendered
// discriminator and the evidence sources and functions.
func TestBuildDiscriminatorAndEvidenceFunctions(t *testing.T) {
	t.Parallel()
	r := scn501Rule(t)
	disc := "{{server}}|{{key}}|{{digest}}"
	long := 8
	r.Report.Fingerprint = &rules.Fingerprint{Discriminator: &disc}
	r.Report.Message = "{{fixed}} {{redacted}} {{cut}} {{absent}} {{secret.length}}"
	r.Report.Evidence = map[string]rules.Evidence{
		"server":   {From: "path:/name"},
		"key":      {From: "each_key"},
		"digest":   {From: "path:/command", Fn: "sha256"},
		"fixed":    {From: "literal:fixed text", Fn: "none"},
		"redacted": {From: "path:/env/GITHUB_TOKEN", Fn: "redact"},
		"cut":      {From: "literal:0123456789abcdef", MaxLength: long},
		"absent":   {From: "path:/no/such/field"},
		"secret":   {From: "value", Fn: "secret_summary"},
	}
	doc := skeletonDoc(token(0))
	got, err := Build(r, mcpRaws(t, r, ".mcp.json", render(doc, "  ", "\n")))
	if err != nil || len(got) != 1 {
		t.Fatalf("Build() = %d findings, %v; want 1", len(got), err)
	}
	canonical := `{"anchor":"key:/mcpServers/github-literal/env/GITHUB_TOKEN","discriminator":"github-literal|GITHUB_TOKEN|sha256:` +
		sha256Hex("npx") + `","path":".mcp.json","rule_id":"SCN-501","v":1}`
	if want := "sha256:" + sha256Hex(canonical); got[0].Fingerprint != want {
		t.Errorf("fingerprint = %s, want %s", got[0].Fingerprint, want)
	}
	// The message as a whole passes through secrets.Redact (§5.4 step 3), whose
	// password_pair pattern reads the probe form <secret:github_token> as an
	// assignment to "secret" and replaces the pattern name with the display
	// form of guard-classification §8.4 (length and digest prefix of the
	// 12 characters "github_token").
	if want := "fixed text <secret:[REDACTED:password_pair len=12 sha256:dfabe215]> 01234567 null 32"; got[0].Message != want {
		t.Errorf("message = %q, want %q", got[0].Message, want)
	}
	if got[0].Evidence["absent"] != nil || got[0].Evidence["cut"] != "01234567" || got[0].Evidence["redacted"] != "<secret:github_token>" {
		t.Errorf("evidence = %+v", got[0].Evidence)
	}
}

// TestEvidenceFunctionsAreTotal checks scan-engine §4.4 (evidence
// functions are total, as rules.Plan.Fields is): secret_summary, host and
// sha256 give null where they do not apply (a value that is no secret probe,
// a value that is no URL, an absent value) instead of failing the finding,
// and never fall back to the raw or the redacted value. A probe still gets
// the §5.4 summary. A let binding is true, false or null.
func TestEvidenceFunctionsAreTotal(t *testing.T) {
	t.Parallel()
	r := scn501Rule(t)
	r.Report.Message = "{{server}}"
	r.Report.Evidence = map[string]rules.Evidence{
		"server":         {From: "path:/name"},
		"secret":         {From: "value", Fn: "secret_summary"},
		"secret_plain":   {From: "path:/command", Fn: "secret_summary"},
		"secret_absent":  {From: "path:/no/such", Fn: "secret_summary"},
		"host_url":       {From: "literal:https://Gateway.example.com:8443/v1", Fn: "host"},
		"host_plain":     {From: "path:/command", Fn: "host"},
		"host_probe":     {From: "value", Fn: "host"},
		"host_absent":    {From: "path:/no/such", Fn: "host"},
		"digest_plain":   {From: "path:/command", Fn: "sha256"},
		"digest_probe":   {From: "value", Fn: "sha256"},
		"digest_absent":  {From: "path:/no/such", Fn: "sha256"},
		"let_true":       {From: "let:tracked"},
		"let_unknown":    {From: "let:undecided"},
		"let_not_listed": {From: "let:nope"},
		"bool_let":       {From: "let:tracked", Fn: "bool"},
		"bool_plain":     {From: "path:/command", Fn: "bool"},
		"bool_absent":    {From: "path:/no/such", Fn: "bool"},
		"bool_unknown":   {From: "let:undecided", Fn: "bool"},
	}
	raws := mcpRaws(t, r, ".mcp.json", render(skeletonDoc(token(0)), "  ", "\n"))
	if len(raws) != 1 {
		t.Fatalf("%d hits, want 1", len(raws))
	}
	raws[0].Lets = map[string]rules.Tri{"tracked": rules.True, "undecided": rules.Unknown}
	got, err := Build(r, raws)
	if err != nil || len(got) != 1 {
		t.Fatalf("Build() = %d findings, %v; want 1", len(got), err)
	}
	ev := got[0].Evidence
	want := map[string]any{
		"server":       "github-literal",
		"secret":       secrets.Summary{Pattern: "github_token", Prefix4: "ghp_", Length: 32, SHA256Prefix: sha256Hex(token(0))[:8]},
		"host_url":     "gateway.example.com",
		"digest_plain": "sha256:" + sha256Hex("npx"),
		"let_true":     true,
		"bool_let":     true,
		"bool_plain":   true, // truthiness, as rules.Plan.Fields (scan-engine §4.4)
	}
	for name := range r.Report.Evidence {
		v, ok := ev[name]
		if !ok {
			t.Errorf("evidence %s is left out, want it present", name)
			continue
		}
		if v != want[name] { // nil for every field not in want
			t.Errorf("evidence %s = %#v, want %#v", name, v, want[name])
		}
	}
	rendered, _ := json.Marshal(got)
	if windows(string(rendered), token(0), 5) || strings.Contains(string(rendered), "<secret:") {
		t.Errorf("the finding holds part of the token or its redacted form: %s", rendered)
	}
}

// TestMessageLimits checks the limits of scan-engine §5.1: a value is cut
// to 120 characters and the message to 600, and a secret that reaches the
// message as text is redacted before the message is cut.
func TestMessageLimits(t *testing.T) {
	t.Parallel()
	r := lineRule()
	r.Report.Evidence = map[string]rules.Evidence{"long": {From: "literal:" + strings.Repeat("\u00e9", 200)}}
	r.Report.Message = "a {{long}} b"
	got, err := Build(r, []Raw{lineRaw("x")})
	if err != nil || len(got) != 1 {
		t.Fatalf("Build() = %d findings, %v; want 1", len(got), err)
	}
	if want := "a " + strings.Repeat("\u00e9", 120) + " b"; got[0].Message != want {
		t.Errorf("message = %q", got[0].Message)
	}
	r.Report.Message = strings.Repeat("{{long}} ", 6) + "token=" + token(0)
	if got, err = Build(r, []Raw{lineRaw("x")}); err != nil || len(got) != 1 {
		t.Fatalf("Build() = %d findings, %v; want 1", len(got), err)
	}
	if n := len([]rune(got[0].Message)); n != 600 || windows(got[0].Message, token(0), 5) {
		t.Errorf("message has %d characters, want 600 and no part of the token: %q", n, got[0].Message)
	}
	r.Report.Message = "short token=" + token(0)
	if got, err = Build(r, []Raw{lineRaw("x")}); err != nil || len(got) != 1 || windows(got[0].Message, token(0), 5) {
		t.Errorf("Build() = %+v, %v; want one finding whose message holds no part of the token", got, err)
	}
}

// TestBuildFailsClosed proves that a hit which cannot be turned into a
// complete finding gives an error and no finding at all, also for the other
// hits of the call: the caller reports the rule as not assessed.
func TestBuildFailsClosed(t *testing.T) {
	t.Parallel()
	str := func(s string) *string { return &s }
	cases := []struct {
		name string
		rule func(r *rules.Rule)
		raw  func(raw *Raw)
		want error
	}{
		{"location: detector", func(r *rules.Rule) { r.Report.Location = "detector" }, nil, ErrUnsupported},
		{"location: capture", func(r *rules.Rule) { r.Report.Location = "capture:x" }, nil, ErrUnsupported},
		{"aggregate: file", func(r *rules.Rule) { r.Report.Aggregate = "file" }, nil, ErrUnsupported},
		{"evidence from detector", func(r *rules.Rule) { r.Report.Evidence["x"] = rules.Evidence{From: "detector"} }, nil, ErrUnsupported},
		{"evidence fn unknown", func(r *rules.Rule) { r.Report.Evidence["x"] = rules.Evidence{From: "value", Fn: "url_path"} }, nil, ErrUnsupported},
		{"message names no evidence field", func(r *rules.Rule) { r.Report.Message = "{{nope}}" }, nil, ErrTemplate},
		{"message reads past a string", func(r *rules.Rule) { r.Report.Message = "{{server.name}}" }, nil, ErrTemplate},
		{"discriminator uses the secret summary", func(r *rules.Rule) {
			r.Report.Fingerprint = &rules.Fingerprint{Discriminator: str("{{secret.sha256_8}}")}
		}, nil, ErrTemplate},
		{"discriminator not known to be NFC", func(r *rules.Rule) {
			r.Report.Fingerprint = &rules.Fingerprint{Discriminator: str("e\u0301")}
		}, nil, ErrNotNFC},
		{"absolute path in a unit", nil, func(raw *Raw) { raw.Hit.Node.File = "/home/alice/dev/app/.mcp.json" }, ErrLocation},
		{"drive path in a unit", nil, func(raw *Raw) { raw.Hit.Node.File = `C:\Users\alice\app\.mcp.json` }, ErrLocation},
		{"path leaves the unit", nil, func(raw *Raw) { raw.Hit.Node.File = "../other/.mcp.json" }, ErrLocation},
		{"empty path", nil, func(raw *Raw) { raw.Hit.Node.File = "" }, ErrLocation},
		{"path not known to be NFC", nil, func(raw *Raw) { raw.Hit.Node.File = "cafe\u0301/.mcp.json" }, ErrNotNFC},
		{"pointer outside the node", nil, func(raw *Raw) { raw.Hit.Pointer = "/env/NO_SUCH_KEY" }, ErrLocation},
		{"TOML key format", nil, func(raw *Raw) { raw.Origin.KeyFormat = KeyTOML }, ErrUnsupported},
		{"unknown key format", nil, func(raw *Raw) { raw.Origin.KeyFormat = "xml_path" }, ErrUnsupported},
		{"unit id absent", nil, func(raw *Raw) { raw.Hit.Node.Unit = "" }, ErrLocation},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := scn501Rule(t)
			r.Report.Evidence = map[string]rules.Evidence{"server": {From: "path:/name"}, "secret": {From: "value", Fn: "secret_summary"}}
			r.Report.Message = "{{server}}"
			doc := skeletonDoc(token(0))
			raws := mcpRaws(t, r, ".mcp.json", render(doc, "  ", "\n"))
			raws = append(raws, raws[0]) // a good hit before the bad one
			if c.rule != nil {
				c.rule(r)
			}
			if c.raw != nil {
				c.raw(&raws[1])
			}
			got, err := Build(r, raws)
			if !errors.Is(err, c.want) || got != nil {
				t.Errorf("Build() = %d findings, %v; want none and %v", len(got), err, c.want)
			}
			if err != nil && (strings.Contains(err.Error(), "alice") || strings.Contains(err.Error(), "nope") || windows(err.Error(), token(0), 5)) {
				t.Errorf("the error echoes its input: %v", err)
			}
		})
	}
	t.Run("nil rule", func(t *testing.T) {
		t.Parallel()
		if got, err := Build(nil, []Raw{lineRaw("x")}); !errors.Is(err, ErrUnsupported) || got != nil {
			t.Errorf("Build(nil) = %d findings, %v", len(got), err)
		}
	})
	t.Run("no hits", func(t *testing.T) {
		t.Parallel()
		if got, err := Build(lineRule(), nil); err != nil || len(got) != 0 {
			t.Errorf("Build() = %d findings, %v; want none and no error", len(got), err)
		}
	})
}

// TestEnd checks the end line and column of a span (scan-engine §5.1):
// exclusive, counted in code points, across lines, and absent when the
// source is missing or the span does not lie in it.
func TestEnd(t *testing.T) {
	t.Parallel()
	src := []byte("{\n  \"k\": \"éa\\tx\",\n  \"m\": [1,\n    2]\n}\n")
	str := strings.Index(string(src), `"é`)
	arr := strings.Index(string(src), "[1")
	cases := []struct {
		name         string
		span         model.Loc
		src          []byte
		line, column int
	}{
		{"one line, a two-byte code point", model.Loc{Line: 2, Col: 8, Offset: str, End: str + len("\"éa\\tx\"")}, src, 2, 15},
		{"across lines", model.Loc{Line: 3, Col: 8, Offset: arr, End: arr + len("[1,\n    2]")}, src, 4, 7},
		{"no source", model.Loc{Line: 2, Col: 8, Offset: str, End: str + 3}, nil, 0, 0},
		{"past the end", model.Loc{Line: 2, Col: 8, Offset: str, End: len(src) + 1}, src, 0, 0},
		{"empty span", model.Loc{Line: 2, Col: 8, Offset: str, End: str}, src, 0, 0},
		{"no start", model.Loc{Offset: str, End: str + 3}, src, 0, 0},
	}
	for _, c := range cases {
		if line, column := end(c.span, c.src); line != c.line || column != c.column {
			t.Errorf("%s: end() = %d, %d; want %d, %d", c.name, line, column, c.line, c.column)
		}
	}
}
