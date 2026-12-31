// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

const builtinFile = "testdata/selftest/builtin.yaml"

// doc parses one document of a layer from its text.
func doc(t *testing.T, file string, l Layer, text string) *Document {
	t.Helper()

	d, err := Parse([]byte(text), Options{File: file, Layer: l})
	if err != nil {
		t.Fatalf("Parse %s: %v", file, err)
	}

	return d
}

func builtinOptions(t *testing.T, base ...Source) TestOptions {
	t.Helper()

	return TestOptions{Builtin: doc(t, builtinFile, LayerBuiltin, string(readFile(t, builtinFile))), Base: base}
}

// exampleRun is one example document under test with its layer, its team and its base.
type exampleRun struct {
	file  string
	layer Layer
	team  string
	base  string // "": none; "02": Example 2; "02r": Example 2 with publish-default relaxable_by every lower layer
}

// exampleRuns are the thirteen example documents of A.12. The overlays take Example 2 as their
// base; the repository document and the user exceptions take an organisation in which
// publish-default may be relaxed by the repository and the user layer, as their comments say.
func exampleRuns() []exampleRun {
	runs := []exampleRun{
		{"08a-team-payments.yaml", LayerTeam, "payments", "02"},
		{"08b-team-docs.yaml", LayerTeam, "docs", "02"},
		{"08c-team-docs-rejected.yaml", LayerTeam, "docs", "02"},
		{"09-repo-exception.yaml", LayerRepo, "", "02r"},
		{"11-user-exceptions.yaml", LayerUser, "", "02r"},
	}

	for _, f := range []string{"01-baseline", "02-org-approvers", "03-unattended-strict", "04-mcp-governed", "05-paths", "06-network", "07-secrets", "10-observe-rollout"} {
		runs = append(runs, exampleRun{f + ".yaml", LayerOrg, "", ""})
	}

	return runs
}

// runExample runs the embedded tests of one example document; text replaces the file's text
// when it is not empty.
func runExample(t *testing.T, r exampleRun, text string) []TestResult {
	t.Helper()

	if text == "" {
		text = string(readFile(t, examplesDir+"/"+r.file))
	}

	var base []Source

	if r.base != "" {
		org := string(readFile(t, examplesDir+"/02-org-approvers.yaml"))
		if r.base == "02r" {
			if strings.Count(org, "relaxable_by: [team]") != 1 {
				t.Fatal("Example 2 no longer has one relaxable_by: [team]")
			}

			org = strings.Replace(org, "relaxable_by: [team]", "relaxable_by: [team, repo, user]", 1)
		}

		base = []Source{{Doc: doc(t, "02-org-approvers.yaml", LayerOrg, org)}}
	}

	return RunTests(Source{Doc: doc(t, r.file, r.layer, text), Team: r.team}, builtinOptions(t, base...))
}

// failures are the messages of the failed tests.
func failures(results []TestResult) []string {
	out := []string{}

	for _, r := range results {
		if r.Failure != nil {
			out = append(out, r.Failure.String())
		}
	}

	return out
}

// TestExampleSelfTests: acceptance criterion 1. Every embedded test of the example documents
// passes, the overlays and the repository document together with their base document.
func TestExampleSelfTests(t *testing.T) {
	files := glob(t, examplesDir+"/*.yaml")
	if len(files) != len(exampleRuns()) {
		t.Fatalf("found %d example policies, the test knows %d", len(files), len(exampleRuns()))
	}

	total := 0

	for _, r := range exampleRuns() {
		results := runExample(t, r, "")
		total += len(results)
		equal(t, r.file, failures(results), []string{})
	}

	if total != 75 {
		t.Errorf("ran %d embedded tests; the examples hold 75", total)
	}
}

// TestSelfTestFailure: acceptance criterion 2. One changed expect in a copy of Example 1 gives
// exactly one POL-E050 message that names the test and shows expected, actual and the rule.
func TestSelfTestFailure(t *testing.T) {
	r := exampleRun{"01-baseline.yaml", LayerOrg, "", ""}
	text := string(readFile(t, examplesDir+"/"+r.file))
	changed := strings.Replace(text, "expect: auto", "expect: blocked", 1)

	results := runExample(t, r, changed)
	got := failures(results)

	line := strings.Count(text[:strings.Index(text, `"git status"`)], "\n") + 1
	want := []string{"01-baseline.yaml:" + itoa(line) + ":5: POL-E050 test 1 (shell: git status): expected blocked, got auto decided by default/shell.read"}
	equal(t, "failures", got, want)

	if len(results) == 0 || results[0].Record.Decision != "auto" || results[0].Record.RuleID != "default/shell.read" {
		t.Errorf("the failed result does not carry the actual record: %+v", results)
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)

	return string(b)
}

// TestSelfTestDeterminism: acceptance criterion 3. The results do not depend on the home
// directory or the working directory of the process (and, run on the Windows job of CI, on the
// operating system): the actions use the synthetic workspace and home only.
func TestSelfTestDeterminism(t *testing.T) {
	// The documents are read before the working directory changes.
	inputs := map[string]string{}
	for _, r := range exampleRuns() {
		inputs[r.file] = string(readFile(t, examplesDir+"/"+r.file))
	}

	run := func() string {
		var out []string

		for _, r := range exampleRuns() {
			for _, res := range runExampleText(t, r, inputs) {
				b, err := json.Marshal(res)
				if err != nil {
					t.Fatal(err)
				}

				out = append(out, string(b))
			}
		}

		return strings.Join(out, "\n")
	}

	before := run()

	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	t.Chdir(t.TempDir())

	if after := run(); after != before {
		t.Errorf("results changed with HOME and the working directory:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// runExampleText is runExample with every document text and the built-in layer taken from
// inputs, so that it reads no file.
func runExampleText(t *testing.T, r exampleRun, inputs map[string]string) []TestResult {
	t.Helper()

	var base []Source

	if r.base != "" {
		org := inputs["02-org-approvers.yaml"]
		if r.base == "02r" {
			org = strings.Replace(org, "relaxable_by: [team]", "relaxable_by: [team, repo, user]", 1)
		}

		base = []Source{{Doc: doc(t, "02-org-approvers.yaml", LayerOrg, org)}}
	}

	opt := TestOptions{Builtin: doc(t, builtinFile, LayerBuiltin, builtinText), Base: base}

	return RunTests(Source{Doc: doc(t, r.file, r.layer, inputs[r.file]), Team: r.team}, opt)
}

// TestBuiltinFixture keeps builtinText and the fixture file the same rules.
func TestBuiltinFixture(t *testing.T) {
	file := doc(t, builtinFile, LayerBuiltin, string(readFile(t, builtinFile)))
	text := doc(t, builtinFile, LayerBuiltin, builtinText)
	equal(t, "rules", file.Rules, text.Rules)
}

// projection is what TestShorthands compares of a synthetic subject.
type projection struct {
	Kind, Client, Tool, Mode, Permission, CWD, Remote, Branch string
	Teams, Roots                                              []string
	Paths                                                     []string // "<op> <path> <exists>"
	Hosts                                                     []string // "<scheme>://<host>:<port>"
	Shell                                                     string   // "<class> <tags> <programs>"
	Args                                                      [][]string
	MCP                                                       string // "<server> <tool> <identity> <arg keys> <args>"
	Fetch                                                     string
	Now                                                       string
}

func project(s Subject) projection {
	a := s.Action
	p := projection{
		Kind: a.Kind, Client: a.Client, Tool: a.NativeTool, Mode: a.Session.Mode, Permission: a.Session.ClientPermission,
		CWD: a.CWD, Remote: a.Repo.Remote, Branch: a.Repo.Branch, Roots: a.WorkspaceRoots, Args: s.Args,
	}

	if a.Identity != nil {
		p.Teams = a.Identity.Teams
	}

	for _, ref := range a.Paths {
		p.Paths = append(p.Paths, ref.Op+" "+ref.Path+" "+map[bool]string{true: "exists", false: "missing"}[ref.Exists != nil && *ref.Exists])
	}

	for _, h := range a.Hosts {
		p.Hosts = append(p.Hosts, h.Scheme+"://"+h.Host+":"+itoa(h.Port))
	}

	if a.Shell != nil {
		p.Shell = a.Shell.Class + " " + strings.Join(a.Shell.Tags, ",") + " " + strings.Join(a.Shell.Programs, ",")
	}

	if a.MCP != nil {
		p.MCP = a.MCP.Server + " " + a.MCP.Tool + " " + a.MCP.ServerIdentity + " " + strings.Join(a.MCP.ArgKeys, ",") + " " + string(a.MCP.Args)
	}

	if a.Fetch != nil {
		p.Fetch = a.Fetch.Method + " " + a.Fetch.URL
	}

	if !s.Now.IsZero() {
		p.Now = s.Now.UTC().Format(time.RFC3339)
	}

	return p
}

// TestShorthands: each action shorthand of A.8 and the defaults of the test keys build their
// action with the synthetic workspace /work/repo and home /home/dev.
func TestShorthands(t *testing.T) {
	const pin = "sl1:de4cghcb09mbxbdtw94n8dgr1g"

	e := Merge([]Source{{Doc: doc(t, "org.yaml", LayerOrg, head+"time: {zone: Europe/London}\nmcp:\n  servers:\n    github: {identity: \""+pin+"\"}\n")}}, MergeOptions{})
	london, err := time.LoadLocation("Europe/London")
	if err != nil {
		t.Fatal(err)
	}

	common := projection{Client: "claude-code", Mode: "interactive", CWD: "/work/repo", Remote: "<local>", Roots: []string{"/work/repo"}}

	with := func(p projection, f func(*projection)) projection {
		f(&p)

		return p
	}

	for _, tc := range []struct {
		name string
		test string
		want projection
	}{
		{"shell", `{action: {shell: "cat src/a.go > /tmp/out.txt"}, expect: auto}`, with(common, func(p *projection) {
			p.Kind, p.Tool, p.Shell = "shell", "Bash", "read  cat"
			p.Paths, p.Args = []string{"write /tmp/out.txt missing", "read /work/repo/src/a.go missing"}, [][]string{{"src/a.go"}}
		})},
		{"shell with a URL", `{action: {shell: "curl -s https://Example.com:8443/x"}, expect: auto}`, with(common, func(p *projection) {
			p.Kind, p.Tool, p.Shell = "shell", "Bash", "unknown network curl"
			p.Hosts, p.Args = []string{"https://example.com:8443"}, [][]string{{"-s", "https://Example.com:8443/x"}}
		})},
		{"read, relative", `{action: {read: "docs/a.md"}, expect: auto}`, with(common, func(p *projection) {
			p.Kind, p.Tool, p.Paths = "file_read", "Read", []string{"read /work/repo/docs/a.md exists"}
		})},
		{"read in the home directory, missing", `{action: {read: "~/.aws/credentials", exists: false}, expect: auto}`, with(common, func(p *projection) {
			p.Kind, p.Tool, p.Paths = "file_read", "Read", []string{"read /home/dev/.aws/credentials missing"}
		})},
		{"write, cleaned", `{action: {write: "src/../.github/x.yml"}, expect: auto}`, with(common, func(p *projection) {
			p.Kind, p.Tool, p.Paths = "file_write", "Write", []string{"write /work/repo/.github/x.yml missing"}
		})},
		{"write, exists", `{action: {write: "/etc/hosts", exists: true}, expect: auto}`, with(common, func(p *projection) {
			p.Kind, p.Tool, p.Paths = "file_write", "Write", []string{"write /etc/hosts exists"}
		})},
		{"mcp, pinned identity", `{action: {mcp: "github.get_issue", args: {number: 1, repo: acme}}, expect: auto}`, with(common, func(p *projection) {
			p.Kind, p.Tool, p.MCP = "mcp_call", "mcp__github__get_issue", "github get_issue "+pin+` number,repo {"number":1,"repo":"acme"}`
		})},
		{"mcp, another identity", `{action: {mcp: "github.a.b", identity: "sl1:other"}, expect: auto}`, with(common, func(p *projection) {
			p.Kind, p.Tool, p.MCP = "mcp_call", "mcp__github__a.b", "github a.b sl1:other  {}"
		})},
		{"mcp, unlisted server", `{action: {mcp: "slack.post"}, expect: auto}`, with(common, func(p *projection) {
			p.Kind, p.Tool, p.MCP = "mcp_call", "mcp__slack__post", "slack post   {}"
		})},
		{"fetch", `{action: {fetch: "https://docs.example.com/a"}, expect: auto}`, with(common, func(p *projection) {
			p.Kind, p.Tool, p.Fetch, p.Hosts = "net_fetch", "WebFetch", "GET https://docs.example.com/a", []string{"https://docs.example.com:443"}
		})},
		{"tool", `{action: {tool: "Task"}, expect: auto}`, with(common, func(p *projection) { p.Kind, p.Tool = "other", "Task" })},
		{
			"every key",
			`{action: {read: "a.txt"}, session: unattended, client: cursor, permission_mode: bypassPermissions, at: "2026-07-01T10:00", ` +
				`repo: "github.com/acme/api", branch: main, teams: [payments, docs], cwd: "sub", expect: auto}`,
			with(common, func(p *projection) {
				p.Kind, p.Tool, p.Mode, p.Client, p.Permission = "file_read", "Read", "unattended", "cursor", "bypassPermissions"
				p.Now, p.Remote, p.Branch, p.Teams, p.CWD = "2026-07-01T09:00:00Z", "github.com/acme/api", "main", []string{"payments", "docs"}, "/work/repo/sub"
				p.Paths = []string{"read /work/repo/sub/a.txt exists"}
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := doc(t, "t.yaml", LayerOrg, head+"tests:\n  - "+tc.test+"\n")

			s, err := synthetic(d.Tests[0], e, london)
			if err != nil {
				t.Fatalf("synthetic: %v", err)
			}

			equal(t, "subject", project(s), tc.want)
		})
	}
}

// TestExpectForms: each expect form of A.8 passes and fails where it should. The word forms
// compare the would decision; the record form compares the record under the real modes.
func TestExpectForms(t *testing.T) {
	text := head + `mode: observe
rules:
  - {id: fetch-leads, when: {kind: net_fetch}, then: {ask: {approvers: leads, two_person: true}}, reason: "R."}
  - {id: tool-blocked, mode: enforce, when: {kind: other}, then: blocked, reason: "R."}
  - {id: write-asks, when: {kind: file_write}, then: ask, reason: "R."}
tests:
  - {action: {fetch: "https://example.com"}, expect: ask}
  - {action: {fetch: "https://example.com"}, expect: {ask: {approvers: leads}}}
  - {action: {fetch: "https://example.com"}, expect: {ask: {approvers: leads, two_person: true}}}
  - {action: {fetch: "https://example.com"}, expect: {ask: {approvers: other}}}
  - {action: {fetch: "https://example.com"}, expect: {decision: ask, route: "approvers:leads", rule: org/fetch-leads, enforced: false}}
  - {action: {fetch: "https://example.com"}, expect: {decision: ask, enforced: true}}
  - {action: {fetch: "https://example.com"}, expect: auto}
  - {action: {tool: "Task"}, expect: blocked}
  - {action: {tool: "Task"}, expect: {decision: blocked, enforced: true, rule: org/tool-blocked}}
  - {action: {tool: "Task"}, expect: {decision: blocked, rule: org/other}}
  - {action: {write: "a.txt"}, expect: {ask: {approvers: leads, two_person: true}}}
  - {action: {write: "a.txt"}, expect: {decision: ask, route: self}}
  - {action: {shell: "git status"}, expect: {decision: auto, rule: default/shell.read, enforced: true}}
  - {name: "auto skips no prompt", action: {shell: "git status"}, expect: {auto: {skip_native_prompt: true}}}
  - {action: {fetch: "https://example.com"}, expect: {ask: {approvers: leads, timeout: 5m}}}
  - {action: {fetch: "https://example.com"}, expect: {ask: {approvers: leads, two_person: false}}}
  - {action: {tool: "Task"}, expect: {ask: {approvers: leads, two_person: false}}}
`
	results := RunTests(Source{Doc: doc(t, "t.yaml", LayerOrg, text)}, builtinOptions(t))

	var passed []bool
	for _, r := range results {
		passed = append(passed, r.Failure == nil)
	}

	equal(t, "passed", passed, []bool{true, true, true, false, true, false, false, true, true, false, false, true, true, false, false, false, false})
	equal(t, "failures", failures(results), []string{
		"t.yaml:12:5: POL-E050 test 4 (fetch: https://example.com): expected ask approvers:other, got ask approvers:leads decided by org/fetch-leads",
		"t.yaml:14:5: POL-E050 test 6 (fetch: https://example.com): expected ask, enforced true, got ask, enforced false decided by org/fetch-leads",
		"t.yaml:15:5: POL-E050 test 7 (fetch: https://example.com): expected auto, got ask decided by org/fetch-leads",
		"t.yaml:18:5: POL-E050 test 10 (tool: Task): expected blocked, rule org/other, got blocked, rule org/tool-blocked decided by org/tool-blocked",
		"t.yaml:19:5: POL-E050 test 11 (write: a.txt): expected ask approvers:leads, two_person, got ask self, not two_person decided by org/write-asks",
		// A member the self-test does not compare is never a pass.
		"t.yaml:22:5: POL-E050 test 14 (auto skips no prompt): cannot be evaluated: the expectation has a member that is not compared",
		"t.yaml:23:5: POL-E050 test 15 (fetch: https://example.com): cannot be evaluated: the expectation has a member that is not compared",
		"t.yaml:24:5: POL-E050 test 16 (fetch: https://example.com): expected ask approvers:leads, not two_person, got ask approvers:leads, two_person decided by org/fetch-leads",
		"t.yaml:25:5: POL-E050 test 17 (tool: Task): expected ask approvers:leads, not two_person, got blocked, not two_person decided by org/tool-blocked",
	})
}

// TestExpectAgainstWould distinguishes the all-enforced evaluation from the
// actual record when a stricter rule is observed inside an enforcing policy (A.8).
func TestExpectAgainstWould(t *testing.T) {
	for _, tc := range []struct {
		name, then, expect string
		pass               bool
	}{
		{"blocked word", "blocked", "blocked", true},
		{"ask word rejects actual", "blocked", "ask", false},
		{"auto word rejects would", "blocked", "auto", false},
		{"ask word accepts any route", "{ask: {approvers: leads, two_person: true}}", "ask", true},
		{"approvers", "{ask: {approvers: leads, two_person: true}}", "{ask: {approvers: leads, two_person: true}}", true},
		{"wrong approvers", "{ask: {approvers: leads, two_person: true}}", "{ask: {approvers: other}}", false},
		{"two-person rule without two_person in the expectation", "{ask: {approvers: leads, two_person: true}}", "{ask: {approvers: leads}}", true},
		{"two-person rule, two_person false", "{ask: {approvers: leads, two_person: true}}", "{ask: {approvers: leads, two_person: false}}", false},
		{"one-person rule, two_person false", "{ask: {approvers: leads}}", "{ask: {approvers: leads, two_person: false}}", true},
		{"one-person rule, two_person true", "{ask: {approvers: leads}}", "{ask: {approvers: leads, two_person: true}}", false},
		{"record", "blocked", "{decision: blocked, rule: org/watch, enforced: true}", true},
		{"route and rule", "{ask: {approvers: leads, two_person: true}}", "{decision: ask, route: 'approvers:leads', rule: org/watch, enforced: true}", true},
		{"actual rule rejected", "blocked", "{decision: blocked, rule: default/shell.publish}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := head + enforce + "rules:\n" + rule("watch", "{kind: shell, class: publish}", tc.then, "mode: observe") +
				"tests:\n  - {action: {shell: 'git push'}, expect: " + tc.expect + "}\n"
			results := RunTests(Source{Doc: doc(t, "t.yaml", LayerOrg, text)}, builtinOptions(t))
			equal(t, "result count", len(results), 1)
			r := results[0]
			equal(t, "expectation passed", r.Failure == nil, tc.pass)
			equal(t, "actual decision", r.Record.Decision, "ask")
			equal(t, "actual route", r.Record.Route, "self")
			equal(t, "actual rule", r.Record.RuleID, "default/shell.publish")
			equal(t, "actual enforced", r.Record.Enforced, true)
			if r.Record.Would == nil || r.Record.Would.RuleID != "org/watch" {
				t.Fatalf("expected a distinct would record, got %+v", r.Record.Would)
			}
			if !tc.pass && (r.Failure == nil || r.Failure.Code != CodeTest || !strings.Contains(r.Failure.Message, "decided by org/watch")) {
				t.Errorf("expected POL-E050 naming the would rule, got %+v", r.Failure)
			}
		})
	}
}

// TestPathPrefixDowngradeDiagnostic checks that the overlap result reaches POL-E027.
func TestPathPrefixDowngradeDiagnostic(t *testing.T) {
	for _, pattern := range []string{"/usr/b*", "./x*"} {
		t.Run(pattern, func(t *testing.T) {
			text := head + enforce + "classify:\n  - {program: '" + pattern + "', subcommand: push, class: local}\n"
			r := Validate([]Input{{Data: []byte(text), File: "t.yaml", Layer: LayerOrg}}, CheckOptions{})
			var got []string
			for _, d := range r.Diagnostics {
				if d.Code == CodeDowngrade && strings.Contains(d.Message, "git push") {
					got = append(got, d.Message)
				}
			}
			equal(t, "git downgrade diagnostics", got, []string{
				"classify entry lowers built-in class of git push",
			})
			equal(t, "validation refused", r.Valid, false)
			equal(t, "validation exit", r.ExitCode, 1)
		})
	}
}

// TestBaseDocuments: an overlay takes part only where applies_to selects the test's teams and
// repository, and a repository document is tested on top of its base (A.8).
func TestBaseDocuments(t *testing.T) {
	base := Source{Doc: doc(t, "org.yaml", LayerOrg, head+enforce+"rules:\n"+rule("pub", "{kind: shell, class: publish}", "{ask: {approvers: leads}}", "relaxable_by: [team, repo]"))}
	overlay := head + `applies_to: {teams: [docs], repos: ["github.com/acme/*"]}
rules:
  - {id: easy, relaxes: pub, when: {kind: shell, class: publish}, then: ask, reason: "R."}
tests:
  - {teams: [docs], repo: "github.com/acme/handbook", action: {shell: "git push"}, expect: {decision: ask, route: self, rule: "team:docs/easy"}}
  - {teams: [payments], repo: "github.com/acme/handbook", action: {shell: "git push"}, expect: {decision: ask, rule: org/pub}}
  - {teams: [docs], action: {shell: "git push"}, expect: {decision: ask, rule: org/pub}}
  - {teams: [docs], repo: "github.com/acme/handbook", action: {shell: "git push"}, expect: {decision: ask, rule: org/pub}}
`
	results := RunTests(Source{Doc: doc(t, "docs.yaml", LayerTeam, overlay), Team: "docs"}, builtinOptions(t, base))
	equal(t, "failures", failures(results), []string{
		"docs.yaml:10:5: POL-E050 test 4 (shell: git push): expected ask, rule org/pub, got ask, rule team:docs/easy decided by team:docs/easy",
	})

	repoDoc := head + enforce + "exceptions:\n" +
		`  - {id: ex, relaxes: pub, when: {kind: shell, program: git}, then: auto, reason: "R.", granted_at: "2026-11-23", expires: "2026-12-05"}` + `
tests:
  - {action: {shell: "git push"}, at: "2026-11-30T10:00", expect: {decision: auto, rule: repo/ex}}
  - {action: {shell: "git push"}, at: "2026-12-06T10:00", expect: {ask: {approvers: leads}}}
  - {action: {shell: "git push"}, expect: {decision: auto, rule: repo/ex}}
`
	equal(t, "repository document", failures(RunTests(Source{Doc: doc(t, "repo.yaml", LayerRepo, repoDoc)}, builtinOptions(t, base))), []string{})

	// Without its base the exception relaxes nothing.
	equal(t, "repository document alone", len(failures(RunTests(Source{Doc: doc(t, "repo.yaml", LayerRepo, repoDoc)}, builtinOptions(t)))), 3)
}

// TestDefaultAt: a test without at is evaluated at noon of the latest granted_at among the
// exceptions of the document under test, so that a valid exception is applied, the same on
// every run; an exception already expired on that day is not.
func TestDefaultAt(t *testing.T) {
	org := Source{Doc: doc(t, "org.yaml", LayerOrg, head+enforce+"rules:\n"+rule("publish-default", "{kind: shell, class: publish}", "ask", "relaxable_by: [user]"))}
	user := head + `exceptions:
  - {id: old, relaxes: publish-default, relaxes_layer: org, when: {kind: shell, class: publish}, then: auto, reason: "R.", granted_at: "2026-11-01", expires: "2026-11-05"}
  - {id: dry, relaxes: publish-default, relaxes_layer: org, when: {kind: shell, program: npm, subcommand: publish, args_match: ["--dry-run"]}, then: auto, reason: "R.", granted_at: "2026-12-10", expires: "2026-12-30"}
  - {id: bad, relaxes: publish-default, relaxes_layer: org, when: {kind: shell, class: publish}, then: auto, reason: "R.", granted_at: "2027-01-10", expires: "2027-01-01"}
tests:
  - {action: {shell: "npm publish --dry-run"}, expect: auto}
  - {action: {shell: "npm publish"}, expect: {decision: ask, rule: org/publish-default}}
  - {action: {shell: "npm publish --dry-run"}, at: "2026-12-31T10:00", expect: ask}
`
	results := RunTests(Source{Doc: doc(t, "exc.yaml", LayerUser, user)}, builtinOptions(t, org))
	equal(t, "failures", failures(results), []string{})
	equal(t, "count", len(results), 3)

	// Without an exception the time stays the zero time: no time condition holds.
	freeze := head + enforce + `time: {zone: UTC, freezes: [{name: f, from: "2000-01-01T00:00", to: "2100-01-01T00:00"}]}
rules:
  - {id: fz, when: {kind: shell, program: git, time: {in_freeze: f}}, then: blocked, reason: "R."}
tests:
  - {action: {shell: "git status"}, expect: auto}
`
	equal(t, "no exception", failures(RunTests(Source{Doc: doc(t, "fz.yaml", LayerOrg, freeze)}, builtinOptions(t))), []string{})
}

// TestSecretLiteralInTest: acceptance criterion 4 (A.8, last paragraph). A test case with a
// credential-shaped literal is reported by the secrets check, and the message does not repeat
// the value.
func TestSecretLiteralInTest(t *testing.T) {
	token := "gh" + "p_" + strings.Repeat("a1B2c3D4", 4) // assembled at run time, never stored whole

	for _, tc := range []struct{ name, test string }{
		{"shell", `{action: {shell: "curl -H 'Authorization: token ` + token + `' https://api.example.com"}, expect: blocked}`},
		{"mcp argument", `{name: "issue", action: {mcp: "github.create_issue", args: {body: "` + token + `"}}, expect: ask}`},
		{"fetch", `{action: {fetch: "https://example.com/?t=` + token + `"}, expect: ask}`},
		{"name", `{name: "uses ` + token + `", action: {tool: Task}, expect: ask}`},
		{"expect rule", `{action: {tool: Task}, expect: {decision: ask, rule: "` + token + `"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			results := RunTests(Source{Doc: doc(t, "t.yaml", LayerOrg, head+"tests:\n  - "+tc.test+"\n")}, builtinOptions(t))
			got := failures(results)

			if len(got) != 1 || !strings.Contains(got[0], "POL-E050 test 1") || !strings.Contains(got[0], "credential-shaped value (github_token)") {
				t.Fatal("want one POL-E050 about a credential-shaped value")
			}

			if strings.Contains(got[0], token) || strings.Contains(got[0], "a1B2c3D4") {
				t.Error("the message repeats the value")
			}
		})
	}
}

// TestSelfTestFailsClosed: a test that cannot be evaluated fails; it never passes.
func TestSelfTestFailsClosed(t *testing.T) {
	ok := doc(t, "t.yaml", LayerOrg, head+"tests:\n  - {action: {tool: Task}, expect: ask}\n  - {action: {tool: Task}, at: \"2026-02-30T10:00\", expect: ask}\n")
	equal(t, "invalid time", failures(RunTests(Source{Doc: ok}, builtinOptions(t))), []string{
		"t.yaml:5:5: POL-E050 test 2 (tool: Task): cannot be evaluated: at is not a valid time",
	})

	noAction := *ok
	noAction.Tests = []Test{{Expect: Expect{Decision: DecisionAuto}}, {Action: TestAction{Tool: "Task"}}}
	equal(t, "no action, no expectation", failures(RunTests(Source{Doc: &noAction}, builtinOptions(t))), []string{
		"t.yaml:4:5: POL-E050 test 1 (no action): cannot be evaluated: the action does not have exactly one shorthand",
		"t.yaml:5:5: POL-E050 test 2 (tool: Task): cannot be evaluated: no expectation",
	})

	// Values that only a typed document can hold: each failure names its own reason.
	typed := *ok
	typed.Tests = []Test{
		{Repo: "\xff", Action: TestAction{Tool: "Task"}, Expect: Expect{Decision: DecisionAsk}},
		{Action: TestAction{MCP: "s.t", Args: map[string]any{"n": math.Inf(1)}}, Expect: Expect{Decision: DecisionAsk}},
	}
	equal(t, "no canonical form", failures(RunTests(Source{Doc: &typed}, builtinOptions(t))), []string{
		"t.yaml:4:5: POL-E050 test 1 (tool: Task): cannot be evaluated: the action has no canonical form for its fingerprint",
		"t.yaml:5:5: POL-E050 test 2 (mcp: s.t): cannot be evaluated: the arguments cannot be written as JSON",
	})

	zone := doc(t, "t.yaml", LayerOrg, head+"time: {zone: No/Such_Zone}\ntests:\n  - {action: {tool: Task}, expect: ask}\n")
	equal(t, "unknown zone", failures(RunTests(Source{Doc: zone}, builtinOptions(t))), []string{
		"t.yaml:5:5: POL-E050 test 1 (tool: Task): cannot be evaluated: the time zone of the document is not known",
	})

	got := RunTests(Source{}, TestOptions{})
	if len(got) != 1 || got[0].Failure == nil || got[0].Failure.Code != CodeTest {
		t.Errorf("RunTests without a document = %+v; want one failure", got)
	}
}

// TestExampleRecordsValidate: every record a self-test returns validates against
// secruna.decision/v1, so that the CLI can print it as the actual record.
func TestExampleRecordsValidate(t *testing.T) {
	r := exampleRun{"02-org-approvers.yaml", LayerOrg, "", ""}

	for _, res := range runExample(t, r, "") {
		// policy_hash (C.6, Hash) needs the digests of the document texts and the engine versions,
		// which RunTests is not given: the self-test leaves it empty, and the record is validated
		// with a placeholder in its place.
		if res.Record.PolicyHash != "" {
			t.Errorf("test %d: policy_hash %q; want empty without digests", res.Index, res.Record.PolicyHash)
		}

		res.Record.PolicyHash = fixedHash

		b, err := json.Marshal(res.Record)
		if err != nil {
			t.Fatal(err)
		}

		if err := schema.Validate("decision-v1", b); err != nil {
			t.Errorf("test %d: %v", res.Index, err)
		}
	}
}

// A built-in document of another layer never produces a passing self-test (A.8); without one
// the tests run with the default built-in layer, so that no protective rule is left out silently.
func TestSelfTestBuiltinLayer(t *testing.T) {
	d := doc(t, "t.yaml", LayerOrg, head+`tests:
  - {action: {read: "~/.ssh/id_ed25519"}, expect: auto}
  - {action: {tool: Task}, expect: ask}
`)
	results := RunTests(Source{Doc: d}, TestOptions{Builtin: &Document{Layer: LayerOrg}})
	equal(t, "result count", len(results), 2)
	for _, r := range results {
		if r.Failure == nil || r.Failure.Code != CodeTest || !strings.Contains(r.Failure.Message, "built-in") || r.Record.Schema != "" {
			t.Error("a wrong-layer built-in must leave every test unevaluated with POL-E050")
		}
	}

	equal(t, "no built-in document", failures(RunTests(Source{Doc: d}, TestOptions{})), []string{
		"t.yaml:4:5: POL-E050 test 1 (read: ~/.ssh/id_ed25519): expected auto, got blocked decided by builtin/secrets-read",
	})
	equal(t, "default layer", RunTests(Source{Doc: d}, TestOptions{}), RunTests(Source{Doc: d}, builtinOptions(t)))

	// A document of the built-in layer is that layer: the default does not join it.
	own := doc(t, "b.yaml", LayerBuiltin, head+"tests:\n  - {action: {read: \"~/.ssh/id_ed25519\"}, expect: {decision: ask, rule: default/file_read.elsewhere}}\n")
	equal(t, "built-in document under test", failures(RunTests(Source{Doc: own}, TestOptions{})), []string{})
}

// Public typed inputs also need scanning, even where Parse restricts a name.
func TestExpectationText(t *testing.T) {
	token := "gh" + "p_" + strings.Repeat("a1B2c3D4", 4)
	for _, x := range []Expect{
		{Decision: DecisionAsk, Route: "approvers:" + token},
		{Decision: DecisionAsk, Rule: token},
		{Then: &Then{Decision: DecisionAsk, Ask: AskOptions{Approvers: token}}},
	} {
		d := doc(t, "t.yaml", LayerOrg, head)
		d.Tests = []Test{{Action: TestAction{Tool: "Task"}, Expect: x}}
		r := RunTests(Source{Doc: d}, builtinOptions(t))[0]
		if r.Failure == nil || !strings.Contains(r.Failure.Message, "credential-shaped") || strings.Contains(r.Failure.Message, token) {
			t.Error("expectation secrets must be reported without repeating the value")
		}
	}
	for _, x := range []Expect{
		{Decision: DecisionAsk, Rule: "org/first\nsecond"},
		{Decision: DecisionAsk, Route: "approvers:first\nsecond"},
		{Then: &Then{Decision: DecisionAsk, Ask: AskOptions{Approvers: "first\nsecond"}}},
	} {
		got := compare(x, nil, schema.Decision{}, schema.Decision{Decision: "ask", RuleID: "org/actual"})
		if strings.ContainsAny(got, "\n\r") || !strings.Contains(got, "first?second") {
			t.Error("expectation diagnostics must escape control characters")
		}
	}
	// Sanitation must not change the equality check.
	if compare(Expect{Decision: DecisionAsk, Rule: "org/a\nb"}, nil, schema.Decision{}, schema.Decision{Decision: "ask", RuleID: "org/a?b"}) == "" {
		t.Error("sanitized lookalikes must not compare equal")
	}
}

// TestSecretInEveryTestString: the secrets check of A.8 reads every string of a test case, the keys
// of the MCP arguments included; neither the message nor the name of the result repeats the value.
func TestSecretInEveryTestString(t *testing.T) {
	token := githubLiteral()
	task, issue := TestAction{Tool: "Task"}, func(args map[string]any) TestAction {
		return TestAction{MCP: "github.create_issue", Args: args}
	}

	for _, tc := range []struct {
		name string
		test Test
	}{
		{"session", Test{Action: task, Session: token}},
		{"client", Test{Action: task, Client: token}},
		{"permission mode", Test{Action: task, PermissionMode: token}},
		{"at", Test{Action: task, At: token}},
		{"repo", Test{Action: task, Repo: "github.com/acme/" + token}},
		{"branch", Test{Action: task, Branch: token}},
		{"team", Test{Action: task, Teams: []string{"docs", token}}},
		{"cwd", Test{Action: task, Cwd: "/work/" + token}},
		{"identity", Test{Action: TestAction{MCP: "github.get_issue", Identity: token}}},
		{"argument key", Test{Action: issue(map[string]any{token: 1})}},
		{"nested argument key", Test{Action: issue(map[string]any{"items": []any{map[string]any{token: "x"}}})}},
		{"on_unreachable", Test{Action: task, Expect: Expect{Then: &Then{Decision: DecisionAsk, Ask: AskOptions{OnUnreachable: token}}}}},
		{"context", Test{Action: task, Expect: Expect{Then: &Then{Decision: DecisionAsk, Ask: AskOptions{Context: token}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.test.Expect.Then == nil {
				tc.test.Expect.Decision = DecisionAsk
			}

			d := doc(t, "t.yaml", LayerOrg, head)
			d.Tests = []Test{tc.test}

			r := RunTests(Source{Doc: d}, builtinOptions(t))[0]
			if r.Failure == nil || !strings.Contains(r.Failure.Message, "credential-shaped value (github_token)") {
				t.Fatal("want a POL-E050 about a credential-shaped value")
			}

			if strings.Contains(r.Failure.Message, token) || strings.Contains(r.Name, token) {
				t.Error("the result repeats the value")
			}
		})
	}

	// A key that only names a credential is no finding.
	d := doc(t, "t.yaml", LayerOrg, head+"tests:\n  - {action: {mcp: github.get_issue, args: {token: {password: 1}}}, teams: [docs], expect: ask}\n")
	equal(t, "ordinary keys", failures(RunTests(Source{Doc: d}, builtinOptions(t))), []string{})
}

func TestFetchUnknownHost(t *testing.T) {
	text := head + `hosts: {corp: [example.com]}
rules:
  - {id: outside, when: {kind: net_fetch, host_not_in: corp}, then: blocked, reason: r}
tests: []
`
	for _, value := range []string{"https://%", "file:///tmp/file", "gopher://example.com", "example.com", "https://outside.test", "https://example.com"} {
		d := doc(t, "t.yaml", LayerOrg, text)
		want := DecisionBlocked
		if value == "https://example.com" {
			want = DecisionAsk
		}
		d.Tests = []Test{{Action: TestAction{Fetch: value}, Expect: Expect{Decision: want}}}
		equal(t, value, failures(RunTests(Source{Doc: d}, builtinOptions(t))), []string{})
	}
}

func TestShellStdinSegmentMatchers(t *testing.T) {
	for _, cmd := range []string{
		"bash <<'EOF'\necho ok\nEOF\ngit push --force",
		"bash <<'EOF'\ngit push --force\nEOF",
		"bash <<< 'git push --force'",
		"bash <<< 'echo ok'; /usr/bin/git push --force",
		"bash <<'OUTER'\nbash <<'INNER'\ngit push --force\nINNER\nOUTER",
	} {
		for _, when := range []string{
			`program: git, args_match: ["--force*"]`,
			`program: git, args_match: ["push"], args_match_none: ["--dry-run"]`,
		} {
			d := doc(t, "t.yaml", LayerOrg, head+"rules:\n  - {id: force, when: {kind: shell, "+when+"}, then: blocked, reason: r}\n")
			d.Tests = []Test{{Action: TestAction{Shell: cmd}, Expect: Expect{Decision: DecisionBlocked, Rule: "org/force"}}}
			equal(t, cmd, failures(RunTests(Source{Doc: d}, builtinOptions(t))), []string{})
		}
	}
	d := doc(t, "t.yaml", LayerOrg, head+`rules:
  - {id: path, when: {program: /usr/bin/git}, then: blocked, reason: r}
`)
	d.Tests = []Test{{Action: TestAction{Shell: "bash <<< 'echo ok'; /usr/bin/git status"}, Expect: Expect{Decision: DecisionBlocked, Rule: "org/path"}}}
	equal(t, "written path", failures(RunTests(Source{Doc: d}, builtinOptions(t))), []string{})
}

func TestShellStdinRefusesUnalignedBodies(t *testing.T) {
	deep := "git status"
	for i := range 5 {
		delim := "END" + itoa(i)
		deep = "bash <<'" + delim + "'\n" + deep + "\n" + delim
	}
	for _, body := range []string{
		deep,
		"bash <<'END'\n" + strings.Repeat("git status;", 257) + "\nEND",
		"bash <<'END'\nif\nEND",
	} {
		d := doc(t, "t.yaml", LayerOrg, head)
		d.Tests = []Test{{Action: TestAction{Shell: body}, Expect: Expect{Decision: DecisionAsk}}}
		r := RunTests(Source{Doc: d}, builtinOptions(t))[0]
		if r.Failure == nil || !strings.Contains(r.Failure.Message, "cannot be evaluated") || r.Record.Schema != "" {
			t.Error("unparsed or over-limit body must leave the test unevaluated")
		}
	}
}

// TestShellHosts: a shell test has the hosts of guard-classification §7.2, not only those of its
// URL words. The remote origin is the repository of the test; what cannot be resolved without
// reading the device is <unknown>.
func TestShellHosts(t *testing.T) {
	const repo, unknown = "github.com/acme/api", "://<unknown>:0"

	for _, tc := range []struct {
		cmd, repo string
		want      []string
	}{
		{"git push", repo, []string{"https://github.com:443"}},
		{"git push origin main", repo, []string{"https://github.com:443"}},
		{"git push", "", []string{unknown}},
		{"git push", "<local>", []string{unknown}},
		{"git push", "github.com/acme\n[remote \"other\"]", []string{unknown}},
		{"git push upstream main", repo, []string{unknown}},
		{"git -C ../other push", repo, []string{unknown}},
		{"git push git@git.example.com:acme/api.git", repo, []string{"ssh://git.example.com:22"}},
		{"ssh dev@build.example.com uptime", "", []string{"ssh://build.example.com:22"}},
		{`ssh "$H"`, "", []string{unknown}},
		{"npm publish", "", []string{"://registry.npmjs.org:0"}},
		{"npm publish --registry https://npm.example.com", "", []string{"https://npm.example.com:443"}},
		{"curl https://example.com/a https://example.com/b", "", []string{"https://example.com:443"}},
		{"bash <<< 'ssh build.example.com'; git push", repo, []string{"ssh://build.example.com:22", "https://github.com:443"}},
		{"git status", repo, nil},
	} {
		t.Run(tc.cmd+" in "+tc.repo, func(t *testing.T) {
			s, err := synthetic(Test{Repo: tc.repo, Action: TestAction{Shell: tc.cmd}}, Merge(nil, MergeOptions{}), time.UTC)
			if err != nil {
				t.Fatal(err)
			}

			equal(t, "hosts", project(s).Hosts, tc.want)
		})
	}

	text := head + enforce + `hosts: {code: [github.com]}
rules:
  - {id: elsewhere, when: {kind: shell, class: publish, host_not_in: code}, then: blocked, reason: "R."}
tests:
  - {repo: "github.com/acme/api", action: {shell: "git push"}, expect: ask}
  - {repo: "git.example.com/acme/api", action: {shell: "git push"}, expect: blocked}
  - {action: {shell: "git push"}, expect: blocked}
`
	equal(t, "failures", failures(RunTests(Source{Doc: doc(t, "t.yaml", LayerOrg, text)}, builtinOptions(t))), []string{})
}

func TestSyntheticEffectiveSecrets(t *testing.T) {
	custom := CustomSecret{Name: "sample", Regex: `acme_[a-z]{16}`}
	value := "acme_" + strings.Repeat("q", 16)
	for _, config := range []struct {
		name           string
		secrets        Secrets
		value, pattern string
	}{
		{"custom", Secrets{Custom: []CustomSecret{custom}}, value, "custom:sample"},
		{"builtin", Secrets{}, githubLiteral(), "github_token"},
		{"disabled", Secrets{Disable: []string{"github_token"}}, githubLiteral(), ""},
		{"allowed", Secrets{Allow: []string{secrets.Fingerprint(githubLiteral())}}, githubLiteral(), ""},
		{"custom allowed", Secrets{Custom: []CustomSecret{custom}, Allow: []string{secrets.Fingerprint(value)}}, value, ""},
	} {
		for _, kind := range []string{"shell", "fetch", "mcp"} {
			t.Run(config.name+"/"+kind, func(t *testing.T) {
				d := doc(t, "org.yaml", LayerOrg, head)
				d.Secrets = &config.secrets
				a := TestAction{Shell: "echo " + config.value}
				where := "command"
				switch kind {
				case "fetch":
					a, where = TestAction{Fetch: "https://example.com/" + config.value}, "url"
				case "mcp":
					a, where = TestAction{MCP: "acme.send", Args: map[string]any{"items": []any{map[string]any{"body": config.value}}}}, "tool_input.items.0.body"
				}
				s, err := synthetic(Test{Action: a}, Merge([]Source{{Doc: d}}, MergeOptions{}), time.UTC)
				if err != nil {
					t.Fatal(err)
				}
				var want []schema.Secret
				if config.pattern != "" {
					want = []schema.Secret{{Pattern: config.pattern, Where: where}}
				}
				equal(t, "secret findings", s.Action.Secrets, want)
			})
		}
	}
}

func TestSelfTestSecretConfiguration(t *testing.T) {
	text := head + `secrets: {custom: [{name: sample, regex: 'acme_[a-z]{16}'}]}
rules:
  - {id: credential, when: {secrets_in_args: ['custom:sample']}, then: blocked, reason: r}
`
	d := doc(t, "org.yaml", LayerOrg, text)
	d.Tests = []Test{{Action: TestAction{Fetch: "https://example.com/acme_" + strings.Repeat("q", 16)}, Expect: Expect{Decision: DecisionBlocked, Rule: "org/credential"}}}
	equal(t, "custom pattern decides", failures(RunTests(Source{Doc: d}, TestOptions{})), []string{})
	for _, config := range []Secrets{
		{Custom: []CustomSecret{{Name: "bad", Regex: "("}}},
		{Disable: []string{"no-such-pattern"}},
		{Allow: []string{"not-a-fingerprint"}},
	} {
		d.Secrets = &config
		d.Tests = []Test{{Action: TestAction{Tool: "Task"}, Expect: Expect{Decision: DecisionAsk}}}
		r := RunTests(Source{Doc: d}, TestOptions{})[0]
		if r.Failure == nil || r.Record.Schema != "" || !strings.Contains(r.Failure.Message, "cannot be evaluated") {
			t.Error("invalid secret configuration must leave the test unevaluated")
		}
	}
	// Suppressing action findings never disables the separate A.8 literal check.
	d.Secrets = &Secrets{Disable: []string{"github_token"}, Allow: []string{secrets.Fingerprint(githubLiteral())}}
	d.Tests = []Test{{Action: TestAction{Fetch: "https://example.com/" + githubLiteral()}, Expect: Expect{Decision: DecisionAsk}}}
	r := RunTests(Source{Doc: d}, TestOptions{})[0]
	if r.Failure == nil || !strings.Contains(r.Failure.Message, "credential-shaped") {
		t.Error("disabled and allow-listed literals must still fail the test case check")
	}
}

func TestSyntheticSecretThresholds(t *testing.T) {
	for _, tc := range []struct{ length, entropy, count int }{
		{16, 100, 1}, {24, 100, 0}, {16, 350, 0},
	} {
		base := doc(t, "org.yaml", LayerOrg, head)
		base.Secrets = &Secrets{Custom: []CustomSecret{{Name: "sample", Regex: `acme_[a-z]{16}`, MinLength: &tc.length, EntropyMin: &tc.entropy}}}
		user := doc(t, "user.yaml", LayerUser, head)
		// A lower layer cannot suppress the inherited custom finding.
		user.Secrets = &Secrets{Allow: []string{secrets.Fingerprint("acme_" + strings.Repeat("q", 16))}}
		e := Merge([]Source{{Doc: base}, {Doc: user}}, MergeOptions{})
		s, err := synthetic(Test{Action: TestAction{MCP: "acme.send", Args: map[string]any{"body": "acme_" + strings.Repeat("q", 16)}}}, e, time.UTC)
		if err != nil {
			t.Fatal(err)
		}
		equal(t, "custom thresholds", len(s.Action.Secrets), tc.count)
	}
}

func TestSelfTestDowngradePermission(t *testing.T) {
	user := doc(t, "user.yaml", LayerUser, head+`classify:
  - {program: git, subcommand: push, class: local}
tests:
  - {action: {shell: git push}, expect: auto}
`)
	org := doc(t, "org.yaml", LayerOrg, head)
	rows, err := BuiltinDowngrades(LayerClassify{LayerUser, user.Classify[0]})
	if err != nil || len(rows) == 0 {
		t.Fatal("expected built-in publish entries for git push")
	}
	for _, row := range rows {
		org.AllowClassifyDowngrade = append(org.AllowClassifyDowngrade, ClassifyDowngrade{Entry: row, By: []Layer{LayerUser}})
	}
	opt := builtinOptions(t, Source{Doc: org})
	equal(t, "permitted downgrade", failures(RunTests(Source{Doc: user}, opt)), []string{})
	org.AllowClassifyDowngrade = nil
	r := RunTests(Source{Doc: user}, opt)[0]
	if r.Failure == nil || r.Record.Decision != "ask" {
		t.Error("without permission the built-in publish classification must decide")
	}
}

func TestSelfTestMergeDiagnostics(t *testing.T) {
	base := Source{Doc: doc(t, "org.yaml", LayerOrg, head)}
	for _, tc := range []struct{ text, code string }{
		{"allow_classify_downgrade: [{entry: git.push, by: [user]}]\n", CodeLayerKey},
		{"defaults: {shell: {publish: auto}}\n", CodeLooser},
	} {
		d := doc(t, "repo.yaml", LayerRepo, head+tc.text+"tests:\n  - {action: {shell: git status}, expect: auto}\n")
		r := RunTests(Source{Doc: d}, builtinOptions(t, base))[0]
		if r.Failure == nil || r.Record.Schema != "" || !strings.Contains(r.Failure.Message, tc.code) {
			t.Errorf("merge error %s must leave the test unevaluated", tc.code)
		}
	}
	// Nonfatal top-layer warnings retain the effective policy's decisions.
	d := doc(t, "user.yaml", LayerUser, head+"secrets: {disable: [github_token]}\ntests:\n  - {action: {shell: git status}, expect: auto}\n")
	equal(t, "merge warning", failures(RunTests(Source{Doc: d}, builtinOptions(t, base))), []string{})
}

func TestSelfTestClientNativeTools(t *testing.T) {
	for _, tc := range []struct{ client, shorthand, tool string }{
		{"claude-code", `shell: git status`, "Bash"},
		{"cursor", `shell: git status`, "Shell"},
		{"cursor", `read: a.txt`, "Read"},
		{"cursor", `write: a.txt`, "Write"},
		{"cursor", `fetch: 'https://example.com'`, "WebFetch"},
		{"cursor", `mcp: acme.list`, "MCP:list"},
		{"codex", `shell: git status`, "Bash"},
		{"codex", `write: a.txt`, "apply_patch"},
		{"codex", `mcp: acme.list`, "mcp__acme__list"},
		{"cursor", `tool: Bash`, "Bash"},
	} {
		t.Run(tc.client+"/"+tc.tool, func(t *testing.T) {
			text := head + "rules:\n  - {id: native, when: {client: " + tc.client + ", native_tool: '" + tc.tool + "'}, then: blocked, reason: r}\n" +
				"tests:\n  - {client: " + tc.client + ", action: {" + tc.shorthand + "}, expect: {decision: blocked, rule: org/native}}\n"
			equal(t, "native matcher", failures(RunTests(Source{Doc: doc(t, "org.yaml", LayerOrg, text)}, TestOptions{})), []string{})
		})
	}
	for _, a := range []TestAction{{Read: "a.txt"}, {Fetch: "https://example.com"}} {
		d := doc(t, "org.yaml", LayerOrg, head)
		d.Tests = []Test{{Client: "codex", Action: a, Expect: Expect{Decision: DecisionAuto}}}
		r := RunTests(Source{Doc: d}, TestOptions{})[0]
		if r.Failure == nil || r.Record.Schema != "" {
			t.Error("a shorthand with no native tool must remain unevaluated")
		}
	}
}

// runTestsSeeds are documents with one embedded test each: every shorthand, and a secret set
// that does not compile.
func runTestsSeeds() []string {
	var seeds []string
	for _, shorthand := range []string{`shell: git status`, `read: a.txt`, `write: a.txt`, `mcp: acme.list, args: {items: [one, two]}`, `fetch: 'https://example.com'`, `tool: Task`} {
		seeds = append(seeds, head+"tests:\n  - {action: {"+shorthand+"}, expect: ask}\n")
	}

	return append(seeds, head+"secrets: {custom: [{name: bad, regex: '('}]}\ntests:\n  - {action: {tool: Task}, expect: ask}\n")
}

// checkRunTests checks the embedded tests of an accepted document for FuzzParsePolicy: the results
// are deterministic, the document is not changed, each test has one result, and a result without a
// record is a failure. It reports whether RunTests ran: a document with more than two tests is
// left out, so that fuzzing the parser stays fast.
func checkRunTests(t *testing.T, d *Document) bool {
	t.Helper()

	if len(d.Tests) == 0 || len(d.Tests) > 2 {
		return false
	}

	before, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}

	first, second := RunTests(Source{Doc: d}, TestOptions{}), RunTests(Source{Doc: d}, TestOptions{})

	after, err := json.Marshal(d)
	if err != nil || string(before) != string(after) || !reflect.DeepEqual(first, second) {
		t.Fatal("RunTests must be deterministic and must not change the document")
	}

	if len(first) != len(d.Tests) {
		t.Fatal("each embedded test must have one result")
	}

	for i, r := range first {
		if r.Index != i+1 || r.Failure == nil && r.Record.Schema != "secruna.decision/v1" || r.Failure != nil && r.Failure.Code != CodeTest {
			t.Fatal("a test must have an evaluated record or a test diagnostic")
		}
	}

	return true
}

// TestRunTestsSeeds: every seed reaches RunTests, so that fuzzing starts from evaluated tests.
func TestRunTestsSeeds(t *testing.T) {
	for _, text := range runTestsSeeds() {
		if !checkRunTests(t, doc(t, "repo.yaml", LayerRepo, text)) {
			t.Errorf("the seed does not reach RunTests:\n%s", text)
		}
	}
}
