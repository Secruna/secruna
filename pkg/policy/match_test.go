// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"errors"
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

// matchDoc holds the scopes, host sets and time data the matcher tests name.
const matchDoc = head + `scopes:
  docs: ["${workspace}/docs/**", "~/notes/**"]
hosts:
  corp: ["*.example.com", "api.example.org"]
  mixed: ["*.EXAMPLE.com"]
  vcs: ["github.com"]
time:
  zone: Europe/London
  freezes:
    - {name: release, from: "2026-12-01T00:00", to: "2026-12-03T09:00"}
    - {name: other, from: "2020-01-01T00:00", to: "2020-01-02T00:00"}
  windows:
    office: {weekdays: [mon, tue, wed, thu, fri], hours: "08:00-18:00"}
    night: {weekdays: [fri], hours: "22:00-06:00"}
    evening: {weekdays: [mon], hours: "18:00-24:00"}
    always: {hours: "00:00-24:00"}
`

// monday is the default evaluation time: Monday 2026-11-23, 10:00 in London.
const monday = "2026-11-23T10:00:00Z"

func instant(t *testing.T, s string) time.Time {
	t.Helper()

	now, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}

	return now
}

// whenOf parses doc with one rule that has the given when block, written as a YAML flow
// mapping, and returns the document and the matchers of the rule.
func whenOf(t *testing.T, doc, when string) (*Document, When) {
	t.Helper()

	d := whensOf(t, doc, []matchCase{{when: when}})

	return d, d.Rules[0].When
}

// whensOf parses doc once with one rule per case; rule i has the when block of case i.
func whensOf(t *testing.T, doc string, cases []matchCase) *Document {
	t.Helper()

	var rules strings.Builder
	for i, tt := range cases {
		rules.WriteString("  - {id: r" + strconv.Itoa(i) + ", when: " + tt.when + ", then: blocked, reason: test}\n")
	}

	return mustParse(t, doc+"rules:\n"+rules.String())
}

// matcherOf builds the matcher of a Linux device with the home /home/alice and the workspace
// /home/alice/proj for the sets of d.
func matcherOf(t *testing.T, d *Document) *Matcher {
	t.Helper()

	ctx := action.PathContext{OS: "linux", Home: "/home/alice"}
	roots := []string{"/home/alice/proj"}

	m, err := NewMatcher(Sets{Builtin: builtinOf(t, ctx, roots), Paths: ctx, WorkspaceRoots: roots, Scopes: d.Scopes, Hosts: d.Hosts, Time: d.Time})
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}

	return m
}

// builtinOf returns the built-in scopes of a device with the path context and the roots.
func builtinOf(t *testing.T, ctx action.PathContext, roots []string) *action.Scopes {
	t.Helper()

	builtin, err := action.NewScopes(ctx, roots, nil)
	if err != nil {
		t.Fatal(err)
	}

	return builtin
}

func ref(path, op string, exists bool) schema.PathRef {
	return schema.PathRef{Path: path, Op: op, Source: "argument", Exists: &exists}
}

func shell(command, class string, tags []string, segs ...schema.Segment) action.Action {
	return action.Action{
		Kind: "shell", Client: "claude-code", NativeTool: "Bash",
		Session: schema.Session{Mode: "interactive", ClientPermission: "acceptEdits"},
		Repo:    schema.Repo{Remote: "github.com/acme/payments-api", Branch: "release/1.2"},
		Shell:   &schema.ActionShell{Command: command, Dialect: "posix", Class: class, Tags: tags, Segments: segs},
	}
}

// subjects returns the actions of the table tests by name. Every action is built by hand in
// the form pkg/action gives it; Args are the argument words of its segments.
func subjects() map[string]Subject {
	push := shell("  ls  &&   git push ", "publish", []string{"network"},
		schema.Segment{Program: "ls", Class: "read"},
		schema.Segment{Program: "git", Subcommand: "push", Class: "publish", Tags: []string{"network"}})
	push.Hosts = []schema.HostRef{{Host: "github.com", Scheme: "ssh", Source: "git_remote"}}

	deploy := func(env string) Subject {
		a := shell("deploy --env "+env, "unknown", nil, schema.Segment{Program: "deploy", Class: "unknown"})

		return Subject{Action: &a, Args: [][]string{{"--env", env}}}
	}

	cat := shell("cat .env README.md", "read", nil, schema.Segment{Program: "cat", Class: "read"})
	cat.Paths = []schema.PathRef{ref("/home/alice/proj/.env", "read", true), ref("/home/alice/proj/README.md", "read", true)}
	catMissing := cat
	catMissing.Paths = []schema.PathRef{ref("/home/alice/proj/.env", "read", false), ref("/home/alice/proj/README.md", "read", true)}

	unresolved := shell("cat $X", "unknown", nil, schema.Segment{Program: "cat", Class: "unknown"})
	unresolved.PathsUnresolved = true

	secret := shell("deploy --token x", "unknown", nil, schema.Segment{Program: "deploy", Class: "unknown"})
	secret.Secrets = []schema.Secret{{Pattern: "github-token", Where: "tool_input.command"}}

	file := func(kind, path, op string, exists bool) action.Action {
		return action.Action{
			Kind: kind, Client: "cursor", NativeTool: "Write", Session: schema.Session{Mode: "unattended"},
			Repo: schema.Repo{Remote: action.RemoteLocal}, Paths: []schema.PathRef{ref(path, op, exists)},
		}
	}
	writeNew := file("file_write", "/home/alice/proj/docs/new.md", "write", false)
	readSSH := file("file_read", "/home/alice/.ssh/id_ed25519", "read", true)

	fetch := func(hosts ...schema.HostRef) Subject {
		return Subject{Action: &action.Action{
			Kind: "net_fetch", Client: "claude-code", NativeTool: "WebFetch", Session: schema.Session{Mode: "interactive"},
			Repo: schema.Repo{Remote: action.RemoteNone}, Hosts: hosts,
		}}
	}

	mcp := action.Action{
		Kind: "mcp_call", Client: "claude-code", NativeTool: "mcp__github__merge_pull_request",
		Session: schema.Session{Mode: "interactive"}, Repo: schema.Repo{Remote: action.RemoteNone},
		MCP: &schema.ActionMCP{
			Server: "github", Tool: "merge_pull_request", ArgKeys: []string{"draft", "method", "pull_number"},
			Args: json.RawMessage(`{"draft": false, "method": "squash", "pull_number": 7}`),
		},
	}

	return map[string]Subject{
		"push":           {Action: &push, Args: [][]string{{}, {"push"}}},
		"deploy-prod":    deploy("prod"),
		"deploy-staging": deploy("staging"),
		"cat":            {Action: &cat, Args: [][]string{{".env", "README.md"}}},
		"cat-missing":    {Action: &catMissing, Args: [][]string{{".env", "README.md"}}},
		"unresolved":     {Action: &unresolved, Args: [][]string{{"$X"}}},
		"secret":         {Action: &secret, Args: [][]string{{"--token", "x"}}},
		"write-new":      {Action: &writeNew},
		"read-ssh":       {Action: &readSSH},
		"fetch":          fetch(schema.HostRef{Host: "a.b.example.com", Scheme: "https", Port: 443, Source: "url"}),
		"fetch-apex":     fetch(schema.HostRef{Host: "example.com", Scheme: "http", Port: 8080, Source: "url"}),
		"fetch-unknown":  fetch(schema.HostRef{Host: "<unknown>"}),
		"mcp":            {Action: &mcp},
	}
}

// matcherKeys are the keys of the matcher table of A.3.2.
func matcherKeys() []string {
	return []string{
		"kind", "client", "native_tool", "class", "tags", "tags_any", "tags_none", "program", "subcommand",
		"args_match", "args_match_none", "command_exact", "command_regex", "path_in", "path_any_in", "path_not_in",
		"path_glob", "path_op", "file_exists", "host_in", "host_any_in", "host_not_in", "scheme", "port",
		"secrets_in_args", "mcp.server", "mcp.tool", "mcp.arg_present", "mcp.arg_equals", "mcp.arg_matches",
		"session.mode", "session.client_permission_mode", "time.in_freeze", "time.within", "time.outside", "repo", "branch",
	}
}

type matchCase struct {
	key     string // the key of A.3.2 the case is about
	when    string // the when block, a YAML flow mapping
	subject string // a name of subjects
	want    bool
	at      string // the evaluation time; monday when empty
}

func matchCases() []matchCase {
	return []matchCase{
		{key: "kind", when: `{kind: shell}`, subject: "push", want: true},
		{key: "kind", when: `{kind: [file_read, file_write]}`, subject: "write-new", want: true},
		{key: "kind", when: `{kind: [file_read, file_write]}`, subject: "push"},
		{key: "client", when: `{client: claude-code}`, subject: "push", want: true},
		{key: "client", when: `{client: [cursor, codex]}`, subject: "push"},
		{key: "native_tool", when: `{native_tool: "Ba*"}`, subject: "push", want: true},
		{key: "native_tool", when: `{native_tool: [Write, Edit]}`, subject: "push"},
		{key: "native_tool", when: `{native_tool: bash}`, subject: "push"}, // case-sensitive

		{key: "class", when: `{class: publish}`, subject: "push", want: true},
		{key: "class", when: `{class: [read, local]}`, subject: "push"},
		{key: "tags", when: `{tags: [network]}`, subject: "push", want: true},
		{key: "tags", when: `{tags: [network, destructive]}`, subject: "push"},
		{key: "tags_any", when: `{tags_any: [destructive, network]}`, subject: "push", want: true},
		{key: "tags_any", when: `{tags_any: [destructive]}`, subject: "push"},
		{key: "tags_none", when: `{tags_none: [destructive]}`, subject: "push", want: true},
		{key: "tags_none", when: `{tags_none: [destructive, network]}`, subject: "push"},

		{key: "program", when: `{program: git}`, subject: "push", want: true},
		{key: "program", when: `{program: [npm, "g?t"]}`, subject: "push", want: true},
		{key: "program", when: `{program: svn}`, subject: "push"},
		{key: "subcommand", when: `{subcommand: "push*"}`, subject: "push", want: true},
		{key: "subcommand", when: `{subcommand: [pull, fetch]}`, subject: "push"},
		{key: "args_match", when: `{args_match: ["--env staging"]}`, subject: "deploy-staging", want: true},
		{key: "args_match", when: `{args_match: ["--env staging"]}`, subject: "deploy-prod"},
		{key: "args_match", when: `{args_match: ["--force*", "pro?"]}`, subject: "deploy-prod", want: true},
		{key: "args_match_none", when: `{args_match_none: ["--env prod", "--force*"]}`, subject: "deploy-staging", want: true},
		{key: "args_match_none", when: `{args_match_none: ["--env prod", "--force*"]}`, subject: "deploy-prod"},
		{key: "command_exact", when: `{command_exact: "ls && git push"}`, subject: "push", want: true},
		{key: "command_exact", when: `{command_exact: ["git push", "ls"]}`, subject: "push"},
		{key: "command_regex", when: `{command_regex: 'git\s+push'}`, subject: "push", want: true},
		{key: "command_regex", when: `{command_regex: '^git'}`, subject: "push"},

		{key: "path_in", when: `{path_in: workspace}`, subject: "cat", want: true},
		{key: "path_in", when: `{path_in: [secrets, docs]}`, subject: "cat"},
		{key: "path_in", when: `{path_in: [temp, docs]}`, subject: "write-new", want: true},
		{key: "path_any_in", when: `{path_any_in: secrets}`, subject: "cat", want: true},
		{key: "path_any_in", when: `{path_any_in: [temp, docs]}`, subject: "cat"},
		{key: "path_not_in", when: `{path_not_in: workspace}`, subject: "read-ssh", want: true},
		{key: "path_not_in", when: `{path_not_in: secrets}`, subject: "cat", want: true},
		{key: "path_not_in", when: `{path_not_in: [workspace, secrets]}`, subject: "cat"},
		{key: "path_glob", when: `{path_glob: ["**/*.md"]}`, subject: "cat", want: true},
		{key: "path_glob", when: `{path_glob: ["${workspace}/docs/**"]}`, subject: "write-new", want: true},
		{key: "path_glob", when: `{path_glob: ["~/.ssh/**"]}`, subject: "read-ssh", want: true},
		{key: "path_glob", when: `{path_glob: ["~/proj/*.txt", "/etc/**"]}`, subject: "cat"},
		{key: "path_op", when: `{path_op: write}`, subject: "write-new", want: true},
		{key: "path_op", when: `{path_op: write}`, subject: "cat"},
		{key: "path_op", when: `{path_op: write, path_any_in: workspace}`, subject: "cat"},
		{key: "path_op", when: `{path_op: read, path_any_in: secrets}`, subject: "cat", want: true},
		{key: "file_exists", when: `{file_exists: false}`, subject: "write-new", want: true},
		{key: "file_exists", when: `{file_exists: true}`, subject: "write-new"},
		{key: "file_exists", when: `{file_exists: true}`, subject: "cat-missing", want: true},
		{key: "file_exists", when: `{file_exists: false}`, subject: "cat-missing"},
		// Only the paths that satisfied the path matcher count: .env is missing, README.md exists.
		{key: "file_exists", when: `{path_any_in: secrets, file_exists: true}`, subject: "cat-missing"},
		{key: "file_exists", when: `{path_any_in: secrets, file_exists: false}`, subject: "cat-missing", want: true},

		{key: "host_in", when: `{host_in: corp}`, subject: "fetch", want: true},
		{key: "host_in", when: `{host_in: [vcs, corp]}`, subject: "fetch-apex"},
		{key: "host_any_in", when: `{host_any_in: [corp, vcs]}`, subject: "push", want: true},
		{key: "host_any_in", when: `{host_any_in: vcs}`, subject: "fetch"},
		{key: "host_not_in", when: `{host_not_in: corp}`, subject: "fetch-apex", want: true},
		{key: "host_not_in", when: `{host_not_in: [vcs, corp]}`, subject: "fetch"},
		{key: "scheme", when: `{scheme: https}`, subject: "fetch", want: true},
		{key: "scheme", when: `{scheme: [http, ftp]}`, subject: "fetch"},
		{key: "port", when: `{port: 443}`, subject: "fetch", want: true},
		{key: "port", when: `{port: 22}`, subject: "push", want: true}, // the default port of ssh
		{key: "port", when: `{port: [80, 443]}`, subject: "fetch-apex"},

		{key: "secrets_in_args", when: `{secrets_in_args: any}`, subject: "secret", want: true},
		{key: "secrets_in_args", when: `{secrets_in_args: any}`, subject: "push"},
		{key: "secrets_in_args", when: `{secrets_in_args: [aws-access-key, github-token]}`, subject: "secret", want: true},
		{key: "secrets_in_args", when: `{secrets_in_args: [aws-access-key]}`, subject: "secret"},

		{key: "mcp.server", when: `{mcp: {server: "git*"}}`, subject: "mcp", want: true},
		{key: "mcp.server", when: `{mcp: {server: [jira, gitlab]}}`, subject: "mcp"},
		{key: "mcp.tool", when: `{mcp: {tool: ["get_*", "merge_*"]}}`, subject: "mcp", want: true},
		{key: "mcp.tool", when: `{mcp: {tool: "delete_*"}}`, subject: "mcp"},
		{key: "mcp.arg_present", when: `{mcp: {arg_present: [method, pull_number]}}`, subject: "mcp", want: true},
		{key: "mcp.arg_present", when: `{mcp: {arg_present: [method, body]}}`, subject: "mcp"},
		{key: "mcp.arg_equals", when: `{mcp: {arg_equals: {pull_number: 7, method: squash, draft: false}}}`, subject: "mcp", want: true},
		{key: "mcp.arg_equals", when: `{mcp: {arg_equals: {method: squash, pull_number: 8}}}`, subject: "mcp"},
		{key: "mcp.arg_equals", when: `{mcp: {arg_equals: {pull_number: "7"}}}`, subject: "mcp"},
		{key: "mcp.arg_equals", when: `{mcp: {arg_equals: {body: x}}}`, subject: "mcp"},
		{key: "mcp.arg_matches", when: `{mcp: {arg_matches: {method: '^(squash|rebase)$'}}}`, subject: "mcp", want: true},
		{key: "mcp.arg_matches", when: `{mcp: {arg_matches: {method: '^merge$'}}}`, subject: "mcp"},
		{key: "mcp.arg_matches", when: `{mcp: {arg_matches: {pull_number: '7'}}}`, subject: "mcp"}, // not a string value

		{key: "session.mode", when: `{session: {mode: interactive}}`, subject: "push", want: true},
		{key: "session.mode", when: `{session: {mode: unattended}}`, subject: "push"},
		{key: "session.client_permission_mode", when: `{session: {client_permission_mode: [plan, acceptEdits]}}`, subject: "push", want: true},
		{key: "session.client_permission_mode", when: `{session: {client_permission_mode: bypassPermissions}}`, subject: "push"},

		{key: "time.in_freeze", when: `{time: {in_freeze: release}}`, subject: "push", want: true, at: "2026-12-02T12:00:00Z"},
		{key: "time.in_freeze", when: `{time: {in_freeze: release}}`, subject: "push"},
		{key: "time.within", when: `{time: {within: [night, office]}}`, subject: "push", want: true},
		{key: "time.within", when: `{time: {within: night}}`, subject: "push"},
		{key: "time.outside", when: `{time: {outside: [night, evening]}}`, subject: "push", want: true},
		{key: "time.outside", when: `{time: {outside: [night, office]}}`, subject: "push"},

		{key: "repo", when: `{repo: ["gitlab.example.com/**", "github.com/acme/payments-*"]}`, subject: "push", want: true},
		{key: "repo", when: `{repo: ["github.com/**"]}`, subject: "push", want: true},
		{key: "repo", when: `{repo: ["github.com/*"]}`, subject: "push"}, // "*" does not cross "/"
		{key: "repo", when: `{repo: ["<local>"]}`, subject: "write-new", want: true},
		{key: "repo", when: `{repo: ["*", "**"]}`, subject: "write-new"}, // <local> matches only the literal
		{key: "branch", when: `{branch: [main, "release/*"]}`, subject: "push", want: true},
		{key: "branch", when: `{branch: [main, "hotfix/**"]}`, subject: "push"},
	}
}

// TestMatchEveryKey: every key of the matcher table of
// A.3.2 has at least one matching and one non-matching case, and every case holds.
func TestMatchEveryKey(t *testing.T) {
	t.Parallel()

	subs := subjects()
	matching, failing := map[string]int{}, map[string]int{}
	cases := matchCases()
	d := whensOf(t, matchDoc, cases)
	m := matcherOf(t, d)

	for i, tt := range cases {
		if tt.want {
			matching[tt.key]++
		} else {
			failing[tt.key]++
		}

		t.Run(tt.key+" "+tt.when+" on "+tt.subject, func(t *testing.T) {
			t.Parallel()

			s, ok := subs[tt.subject]
			if !ok {
				t.Fatalf("no subject %q", tt.subject)
			}

			s.Now = instant(t, monday)
			if tt.at != "" {
				s.Now = instant(t, tt.at)
			}

			if got := m.Match(d.Rules[i].When, s); got != tt.want {
				t.Errorf("Match = %v, want %v", got, tt.want)
			}
		})
	}

	for _, key := range matcherKeys() {
		if matching[key] == 0 || failing[key] == 0 {
			t.Errorf("key %s has %d matching and %d non-matching cases, want at least one of each", key, matching[key], failing[key])
		}
	}

	if len(matching) != len(matcherKeys()) {
		t.Errorf("the cases name %d keys, the table of A.3.2 has %d", len(matching), len(matcherKeys()))
	}
}

// check runs cases that share one document and one evaluation time.
func check(t *testing.T, doc string, cases []matchCase) {
	t.Helper()

	subs := subjects()
	d := whensOf(t, doc, cases)
	m := matcherOf(t, d)

	for i, tt := range cases {
		s, ok := subs[tt.subject]
		if !ok {
			t.Fatalf("no subject %q", tt.subject)
		}

		s.Now = instant(t, monday)

		if got := m.Match(d.Rules[i].When, s); got != tt.want {
			t.Errorf("%s on %s: Match = %v, want %v", tt.when, tt.subject, got, tt.want)
		}
	}
}

// TestSegmentRule is acceptance criterion 2: program, subcommand and argument matchers hold
// on the same segment, class on the whole command, and a multi-word args_match pattern
// matches consecutive words (PR-9, A9).
func TestSegmentRule(t *testing.T) {
	t.Parallel()

	check(t, matchDoc, []matchCase{
		{when: `{program: git, subcommand: "push*"}`, subject: "push", want: true},
		{when: `{class: publish}`, subject: "push", want: true},
		{when: `{program: git, subcommand: "push*", class: publish}`, subject: "push", want: true},
		{when: `{program: ls, class: publish}`, subject: "push", want: true}, // class is of the whole command
		{when: `{program: ls, subcommand: "push*"}`, subject: "push"},        // two different segments
		{when: `{program: git, args_match: ["push"]}`, subject: "push", want: true},
		{when: `{program: ls, args_match: ["push"]}`, subject: "push"},
		{when: `{program: ls, args_match_none: ["push"]}`, subject: "push", want: true},
		{when: `{program: git, args_match_none: ["push"]}`, subject: "push"},
		{when: `{args_match: ["--env staging"]}`, subject: "deploy-prod"},
		{when: `{args_match: ["--env staging"]}`, subject: "deploy-staging", want: true},
		{when: `{args_match: ["--env", "staging"]}`, subject: "deploy-prod", want: true}, // a list is an OR (A9)
		{when: `{args_match: ["--env  pr*"]}`, subject: "deploy-prod", want: true},
		{when: `{args_match: ["prod --env"]}`, subject: "deploy-prod"},
		{when: `{args_match: ["--env prod extra"]}`, subject: "deploy-prod"},
	})

	// The words must be consecutive.
	spread := shell("deploy --env x staging", "unknown", nil, schema.Segment{Program: "deploy", Class: "unknown"})
	d, when := whenOf(t, matchDoc, `{args_match: ["--env staging"]}`)

	if matcherOf(t, d).Match(when, Subject{Action: &spread, Args: [][]string{{"--env", "x", "staging"}}}) {
		t.Error("--env staging matches the words --env x staging")
	}
}

// TestSegmentRuleTakesOneSegment pins the last sentence of the segment rule of A.3.2: the rule
// matches when some segment satisfies all four matchers, so args_match_none says nothing about
// the other segments. A rule that must see every segment is the positive, stricter one.
func TestSegmentRuleTakesOneSegment(t *testing.T) {
	t.Parallel()

	git := schema.Segment{Program: "git", Subcommand: "push", Class: "publish"}
	both := shell("git push && git push --force", "publish", nil, git, git)
	forced := shell("git push --force", "publish", nil, git)

	d, none := whenOf(t, matchDoc, `{program: git, args_match_none: ["--force"]}`)
	_, some := whenOf(t, matchDoc, `{program: git, args_match: ["--force"]}`)
	m := matcherOf(t, d)

	two := Subject{Action: &both, Args: [][]string{{"push"}, {"push", "--force"}}}
	if !m.Match(none, two) || !m.Match(some, two) {
		t.Error("one clean and one forced segment: want args_match_none and args_match to hold, each on its own segment")
	}

	if one := (Subject{Action: &forced, Args: [][]string{{"push", "--force"}}}); m.Match(none, one) || !m.Match(some, one) {
		t.Error("one forced segment: want args_match only")
	}
}

// TestMisalignedArgumentWords: argument words whose written program is that of another segment
// belong to that segment, so they are unknown and no argument matcher reads them.
func TestMisalignedArgumentWords(t *testing.T) {
	t.Parallel()

	a := shell("ls && ./bin/git push --force", "publish", nil,
		schema.Segment{Program: "ls", Class: "read"}, schema.Segment{Program: "git", Subcommand: "push", Class: "publish"})
	m := matcherOf(t, mustParse(t, matchDoc))
	none := When{Program: OneOrMore{"git"}, ArgsMatchNone: []string{"--force"}}
	some := When{Program: OneOrMore{"git"}, ArgsMatch: []string{"--force"}}

	swapped := Subject{Action: &a, Args: [][]string{{"push", "--force"}, {}}, Written: []string{"./bin/git", "ls"}}
	for _, w := range []When{none, some} {
		if got, err := m.MatchChecked(w, swapped); got || !errors.Is(err, ErrArgs) {
			t.Errorf("words in another order: MatchChecked = %v, %v; want ErrArgs", got, err)
		}
	}

	// A written word that names no segment, as a marker or a quoted word, proves nothing.
	for _, written := range [][]string{nil, {"ls", "./bin/git"}, {"ls", "GIT"}, {"ls", "tool/marker"}, {"", "git"}} {
		s := Subject{Action: &a, Args: [][]string{{}, {"push", "--force"}}, Written: written}
		if got, err := m.MatchChecked(some, s); !got || err != nil {
			t.Errorf("written %q: args_match = %v, %v; want true", written, got, err)
		}

		if got, err := m.MatchChecked(none, s); got || err != nil {
			t.Errorf("written %q: args_match_none = %v, %v; want false", written, got, err)
		}
	}
}

// TestProgramPatternWithSlash: a program pattern containing "/" is compared with the program
// word as written, one without "/" with the base name (A.3.2); without the written words a
// pattern with "/" holds for no segment.
func TestProgramPatternWithSlash(t *testing.T) {
	t.Parallel()

	a := shell("ls && ./ops/deploy --env staging", "unknown", nil,
		schema.Segment{Program: "ls", Class: "read"}, schema.Segment{Program: "deploy", Class: "unknown"})
	written := Subject{Action: &a, Args: [][]string{{}, {"--env", "staging"}}, Written: []string{"ls", "./ops/deploy"}}
	unknown := Subject{Action: &a, Args: written.Args}
	short := Subject{Action: &a, Args: written.Args, Written: []string{"./ops/deploy"}}

	cases := []struct {
		when    string
		subject Subject
		want    bool
	}{
		{`{program: "./ops/deploy"}`, written, true},
		{`{program: "./ops/*"}`, written, true},
		{`{program: "*/deploy"}`, written, true},
		{`{program: deploy}`, written, true},
		{`{program: "dep*"}`, written, true},
		{`{program: "ops/deploy"}`, written, false},
		{`{program: "./ops/migrate"}`, written, false},
		{`{program: "./*"}`, written, true},
		{`{program: "./ops/deploy", args_match: ["--env staging"]}`, written, true},
		{`{program: "./ops/deploy", args_match: ["--env prod"]}`, written, false},
		{`{program: "./ops/deploy"}`, unknown, false},
		{`{program: deploy}`, unknown, true},
		{`{program: "./ops/deploy"}`, short, false},
		{`{program: "./ls"}`, written, false},
	}

	for _, c := range cases {
		d, when := whenOf(t, matchDoc, c.when)
		if got := matcherOf(t, d).Match(when, c.subject); got != c.want {
			t.Errorf("%s with written %q = %v, want %v", c.when, c.subject.Written, got, c.want)
		}
	}
}

// TestUnknownProgramWord: when the program words as written are not known, a pattern with "/"
// that the base name of a segment may satisfy is ErrArgs, so that a rule that blocks can still
// decide; a rule that cannot hold in any case is no error.
func TestUnknownProgramWord(t *testing.T) {
	t.Parallel()

	a := shell("./ops/deploy --env staging", "unknown", nil, schema.Segment{Program: "deploy", Class: "unknown"})
	none := shell("", "unknown", nil)
	args := [][]string{{"--env", "staging"}}

	for _, c := range []struct {
		when    string
		subject Subject
		want    bool
		err     error
	}{
		{`{program: "./ops/deploy"}`, Subject{Action: &a, Args: args}, false, ErrArgs},
		{`{program: "./ops/deploy"}`, Subject{Action: &a, Args: args, Written: []string{"ls", "./ops/deploy"}}, false, ErrArgs},
		{`{program: "*/deploy"}`, Subject{Action: &a, Args: args}, false, ErrArgs},
		{`{program: "./o*"}`, Subject{Action: &a, Args: args}, false, ErrArgs},
		{`{program: "./{x,ops/deploy}"}`, Subject{Action: &a, Args: args}, false, ErrArgs},
		{`{program: "./ops/deploy", args_match: ["--env staging"]}`, Subject{Action: &a, Args: args}, false, ErrArgs},
		// the rule cannot hold, whatever the word is
		{`{program: "./ops/migrate"}`, Subject{Action: &a, Args: args}, false, nil},
		{`{program: "./ops/deploy", args_match: ["--env prod"]}`, Subject{Action: &a, Args: args}, false, nil},
		{`{program: "./ops/deploy", class: publish}`, Subject{Action: &a, Args: args}, false, nil},
		{`{program: "./ops/deploy", kind: file_read}`, Subject{Action: &a, Args: args}, false, nil},
		{`{program: "./ops/deploy"}`, Subject{Action: &none}, false, nil},
		// another alternative holds, or the word is known
		{`{program: ["./ops/deploy", deploy]}`, Subject{Action: &a, Args: args}, true, nil},
		{`{program: "./ops/deploy"}`, Subject{Action: &a, Args: args, Written: []string{"./ops/deploy"}}, true, nil},
		{`{program: "./ops/deploy"}`, Subject{Action: &a, Args: args, Written: []string{"./bin/deploy"}}, false, nil},
	} {
		d, when := whenOf(t, matchDoc, c.when)
		if got, err := matcherOf(t, d).MatchChecked(when, c.subject); got != c.want || !errors.Is(err, c.err) {
			t.Errorf("%s with written %q = %v, %v; want %v, %v", c.when, c.subject.Written, got, err, c.want, c.err)
		}
	}

	// With neither the argument words nor the program word known, the rule that blocks decides
	// and the rule that allows does not.
	deploy := `{kind: shell, program: "./ops/deploy", args_match: ["--env prod"]}`
	for then, want := range map[string]string{"blocked": "org/ops", "auto": "default/shell.unknown"} {
		p := policyOf(t, org(enforce+"rules:\n"+rule("ops", deploy, then)))
		if got := Evaluate(Subject{Action: &a}, p); got.RuleID != want {
			t.Errorf("then %s with unknown words: %s decided by %s, want %s", then, got.Decision, got.RuleID, want)
		}
	}
}

// TestDynamicProgramWord: a program word with an expansion has no base name. A pattern without "/"
// that names a program does not match it, one with "/" is compared with its text, and a rule that
// blocks a directory therefore also decides for a word whose last component is not known.
func TestDynamicProgramWord(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		pattern, word string
		want          bool
	}{
		{"deploy", "./ops/$X", false},
		{"$X", "$X", false},
		{"./ops/*", "./ops/$X", true},
		{"./ops/deploy", "./ops/$X", false},
		{"/usr/bin/git", "$G", false},
		{"/usr/bin/git", "/usr/bin/$(echo git)", false},
	} {
		a := shell(c.word+" now", "unknown", []string{"indirection"}, schema.Segment{Program: "<dynamic>", Class: "unknown"})
		s := Subject{Action: &a, Args: [][]string{{"now"}}, Written: []string{c.word}}
		p := policyOf(t, org(enforce+"rules:\n"+rule("ops", `{kind: shell, program: "`+c.pattern+`"}`, "blocked")))

		want := "default/shell.unknown"
		if c.want {
			want = "org/ops"
		}

		if got := Evaluate(s, p); got.RuleID != want {
			t.Errorf("program %q on %q: %s decided by %s, want %s", c.pattern, c.word, got.Decision, got.RuleID, want)
		}
	}
}

// TestPathAnyInAndPathIn is acceptance criterion 3 (A2).
func TestPathAnyInAndPathIn(t *testing.T) {
	t.Parallel()

	check(t, matchDoc, []matchCase{
		{when: `{path_any_in: secrets}`, subject: "cat", want: true},
		{when: `{path_in: secrets}`, subject: "cat"},
		{when: `{path_in: secrets}`, subject: "read-ssh", want: true},
	})
}

// TestHostPatterns is acceptance criterion 4 (A.4.2, PR-20, PR-21).
func TestHostPatterns(t *testing.T) {
	t.Parallel()

	const doc = head + "hosts:\n  wild: [\"*.example.com\"]\n  exact: [\"Example.com\"]\n  six: [\"[2001:db8::1]\"]\n"

	hosts := map[string]bool{
		"a.b.example.com": true, "a.example.com": true, "example.com": false, "badexample.com": false,
		"example.com.evil.test": false, "<unknown>": false,
	}
	d, in := whenOf(t, doc, `{host_in: wild}`)
	_, notIn := whenOf(t, doc, `{host_not_in: wild}`)
	m := matcherOf(t, d)

	for host, want := range hosts {
		s := Subject{Action: &action.Action{Kind: "net_fetch", Hosts: []schema.HostRef{{Host: host}}}}
		if got := m.Match(in, s); got != want {
			t.Errorf("host_in *.example.com on %s = %v, want %v", host, got, want)
		}

		if got := m.Match(notIn, s); got == want {
			t.Errorf("host_not_in *.example.com on %s = %v, want %v", host, got, !want)
		}
	}

	check(t, doc, []matchCase{
		{when: `{host_in: exact}`, subject: "fetch-apex", want: true}, // hosts compare without case
		{when: `{host_in: exact}`, subject: "fetch"},
		{when: `{host_in: [wild, exact, six]}`, subject: "fetch-unknown"}, // <unknown> is outside every set
		{when: `{host_any_in: [wild, exact, six]}`, subject: "fetch-unknown"},
		{when: `{host_not_in: [wild, exact, six]}`, subject: "fetch-unknown", want: true},
		{when: `{host_not_in: six}`, subject: "fetch", want: true},
		{when: `{host_not_in: nowhere}`, subject: "fetch"}, // an undefined set is ErrUndefined, never a vacuous match
	})

	six := Subject{Action: &action.Action{Kind: "net_fetch", Hosts: []schema.HostRef{{Host: "[2001:db8::1]"}, {Host: "a.example.com"}}}}
	if _, w := whenOf(t, doc, `{host_in: [six, wild]}`); !m.Match(w, six) {
		t.Error("host_in does not take the union of the sets")
	}

	if _, w := whenOf(t, doc, `{host_in: six}`); m.Match(w, six) {
		t.Error("host_in matches with one host outside the set")
	}
}

// TestUnresolvedPaths is acceptance criterion 5 (PR-14, guard-classification §4.3).
func TestUnresolvedPaths(t *testing.T) {
	t.Parallel()

	check(t, matchDoc, []matchCase{
		{when: `{path_not_in: workspace}`, subject: "unresolved", want: true},
		{when: `{path_in: workspace}`, subject: "unresolved"},
		{when: `{path_any_in: workspace}`, subject: "unresolved"},
		{when: `{file_exists: false}`, subject: "unresolved"},
	})

	// A known path inside the scope does not make an action with an unresolved path "all inside".
	subs := subjects()
	mixed := *subs["cat"].Action
	mixed.PathsUnresolved = true

	d, in := whenOf(t, matchDoc, `{path_in: workspace}`)
	_, notIn := whenOf(t, matchDoc, `{path_not_in: workspace}`)
	_, anyIn := whenOf(t, matchDoc, `{path_any_in: workspace}`)
	m := matcherOf(t, d)

	if s := (Subject{Action: &mixed}); m.Match(in, s) || !m.Match(notIn, s) || !m.Match(anyIn, s) {
		t.Error("with a known path inside and an unresolved path: want path_in false, path_not_in and path_any_in true")
	}
}

// TestAbsentFieldIsNoMatch is general rule 2 of A.3.2: a matcher on a field the action does
// not have never matches, whatever its polarity.
func TestAbsentFieldIsNoMatch(t *testing.T) {
	t.Parallel()

	check(t, matchDoc, []matchCase{
		{when: `{class: [read, local, publish, outbound, unknown]}`, subject: "write-new"},
		{when: `{tags_none: [destructive]}`, subject: "write-new"},
		{when: `{program: "*"}`, subject: "write-new"},
		{when: `{subcommand: "*"}`, subject: "deploy-prod"}, // a segment without a sub-command
		{when: `{args_match_none: ["--force"]}`, subject: "mcp"},
		{when: `{command_regex: '.*'}`, subject: "fetch"},
		{when: `{command_exact: "x"}`, subject: "fetch"},
		{when: `{path_not_in: workspace}`, subject: "push"}, // no path at all
		{when: `{path_in: workspace}`, subject: "push"},
		{when: `{path_glob: ["**"]}`, subject: "push"},
		{when: `{path_op: read}`, subject: "push"},
		{when: `{file_exists: false}`, subject: "push"},
		{when: `{host_not_in: corp}`, subject: "cat"}, // no host at all
		{when: `{host_in: corp}`, subject: "cat"},
		{when: `{scheme: https}`, subject: "cat"},
		{when: `{port: 443}`, subject: "cat"},
		{when: `{scheme: https}`, subject: "fetch-unknown"},
		{when: `{port: [22, 80, 443]}`, subject: "fetch-unknown"},
		{when: `{mcp: {server: "*"}}`, subject: "push"},
		{when: `{mcp: {arg_present: [method]}}`, subject: "push"},
		{when: `{session: {client_permission_mode: [default, plan]}}`, subject: "write-new"},
		{when: `{repo: ["**"]}`, subject: "fetch"}, // not inside a repository
		{when: `{branch: ["**"]}`, subject: "write-new"},
		{when: `{time: {within: nowhere}}`, subject: "push"},
		{when: `{time: {in_freeze: nowhere}}`, subject: "push"},
	})

	// Argument words that the caller does not supply are unknown: neither args matcher holds.
	subs := subjects()
	noArgs := Subject{Action: subs["deploy-prod"].Action}

	for _, w := range []string{`{args_match: ["--env prod"]}`, `{args_match_none: ["--force"]}`} {
		if d, when := whenOf(t, matchDoc, w); matcherOf(t, d).Match(when, noArgs) {
			t.Errorf("%s matches without argument words", w)
		}
	}

	d, when := whenOf(t, matchDoc, `{kind: shell}`)
	if matcherOf(t, d).Match(when, Subject{}) {
		t.Error("a when block matches a subject without an action")
	}
}

// TestKeysAreAndListsAreOr is general rule 1 of A.3.2.
func TestKeysAreAndListsAreOr(t *testing.T) {
	t.Parallel()

	check(t, matchDoc, []matchCase{
		{when: `{kind: shell, client: claude-code, class: publish, branch: ["release/*"]}`, subject: "push", want: true},
		{when: `{kind: shell, client: cursor, class: publish}`, subject: "push"},
		{when: `{kind: shell, class: publish, session: {mode: unattended}}`, subject: "push"},
		{when: `{kind: [mcp_call, shell], program: [svn, git]}`, subject: "push", want: true},
		{when: `{mcp: {server: github, tool: "delete_*"}}`, subject: "mcp"},
		{when: `{path_any_in: secrets, path_not_in: secrets, path_glob: ["**/README.md"]}`, subject: "cat", want: true},
	})

	// The schema refuses an empty when block; the zero value of the model has no matcher and holds.
	if push := subjects()["push"]; !matcherOf(t, mustParse(t, matchDoc)).Match(When{}, push) {
		t.Error("a when block without a matcher does not match")
	}
}

// TestGlobDialect covers general rule 3: in a word glob "*" takes any run of characters, in a
// repository or branch glob it stops at "/" and "**" crosses it; classes, alternatives and the
// escape; matching is case-sensitive and covers the whole word.
func TestGlobDialect(t *testing.T) {
	t.Parallel()

	tests := []struct {
		glob, s    string
		word, want bool
	}{
		{"release/*", "release/1.0/rc", true, true},
		{"release/*", "release/1.0/rc", false, false},
		{"release/**", "release/1.0/rc", false, true},
		{"**/main", "main", false, true},
		{"**/main", "team/a/main", false, true},
		{"**/main", "domain", false, false},
		{"feature/?", "feature//", false, false},
		{"v[0-9].{0,1}", "v2.1", true, true},
		{"v[0-9].{0,1}", "v2.2", true, false},
		{"v[!0-9]", "vx", true, true},
		{"v[^0-9]", "v1", true, false},
		{`a\*b`, "a*b", true, true},
		{`a\*b`, "axb", true, false},
		{"a.b", "axb", true, false},
		{"git", "git2", true, false},
		{"git", "Git", true, false},
		{"--force*", "--force-with-lease", true, true},
		// Outside a word glob a class never matches "/", negated or as a range around it.
		{"github.com/acme[!_]*", "github.com/acme/web", false, false},
		{"github.com/acme[^_]*", "github.com/acme-web", false, true},
		{"github.com/acme[!_]*", "github.com/acme_web", false, false},
		{"a[.-9]b", "a/b", false, false},
		{"a[.-9]b", "a.b", false, true},
		{"a[.-9]b", "a5b", false, true},
		{"a[/]b", "a/b", false, false},
		{"a[!_]b", "a/b", true, true},
		{"a[.-9]b", "a/b", true, true},
		// An escape inside a class, a negation sign that is a member, and a hyphen at an end.
		{`v[\]x]`, "v]", true, true},
		{`v[a\-z]`, "v-", true, true},
		{`v[a\-z]`, "vm", true, false},
		{"v[!^]", "v^", true, false},
		{"v[!^]", "va", true, true},
		{"v[a-]", "v-", true, true},
		{"v[é-ü]", "vö", true, true},
		{"v[z-a]", "vb", true, false},
		// "**" crosses "/" only as a whole segment, and then takes zero segments too.
		{"release/**", "release", false, true},
		{"release/**", "releases", false, false},
		{"release/**/rc", "release/rc", false, true},
		{"release**", "release/1.0", false, false},
		{"release**", "release-1.0", false, true},
		{"rel**/rc", "rel/1.0/rc", false, false},
		{"rel**/rc", "release/rc", false, true},
		{"{release/**,main}", "release/1.0/rc", false, true},
		{"{**/rc,main}", "release/1.0/rc", false, true},
		{"rel{x,**}", "rel/1.0", false, false},
		{"release/**/**", "release", false, true},
		{"release/**/**rc", "release/a/b/rc", false, true},
		// "[" without a class is text; a negation of nothing is refused.
		{"[", "[", true, true},
		{"[[]", "[", true, true},
		{"a[]", "a[]", true, true},
		{"a[!]", "a!", true, false},
		{"a[!]", "a[!]", true, false},
		// anyGlob is the inner helper; MatchChecked refuses these two with ErrPattern
		// before anyGlob runs (TestMatchChecked).
		{"{a,b", "a", true, false},
		{strings.Repeat("a", 1025), strings.Repeat("a", 1025), true, false},
	}
	for _, tt := range tests {
		if got := anyGlob([]string{tt.glob}, tt.s, tt.word); got != tt.want {
			t.Errorf("glob %q on %q (word %v) = %v, want %v", tt.glob, tt.s, tt.word, got, tt.want)
		}
	}
}

// TestPathGlobAgreesWithAction compares the repository and branch globs with the globs of
// pkg/action, the other implementation of the dialect of guard-classification §4.5, on
// generated patterns and names.
func TestPathGlobAgreesWithAction(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: a fixed seed keeps the cases the same in every run
	text := func(parts ...string) string {
		var b strings.Builder
		for range 1 + r.IntN(6) {
			b.WriteString(parts[r.IntN(len(parts))])
		}

		return b.String()
	}

	matches := 0

	for range 20_000 {
		glob := text("a", "b", "-", "/", "/", "*", "**", "/**", "**/", "?", "[a-b]", "[^a]", "[.-9]", "{a,b}", "{**/a,b}", `\*`)
		name := text("a", "b", "-", "/", "/", "5", "*")

		if strings.Contains("/"+glob+"/", "//") || strings.Contains("/"+name+"/", "//") {
			continue // pkg/action cleans empty segments away
		}

		other, err := action.CompileGlob("/"+glob, action.PathContext{OS: "linux"})
		if err != nil {
			t.Fatalf("glob %q: %v", glob, err)
		}

		want := other.Match("/" + name)
		if got := anyGlob([]string{glob}, name, false); got != want {
			t.Errorf("glob %q on %q = %v, pkg/action has %v", glob, name, got, want)
		}

		if want {
			matches++
		}
	}

	if matches < 100 {
		t.Errorf("only %d generated names match, want at least 100", matches)
	}
}

// TestGlobVariables covers the expansions of a scope glob and of path_glob: "~", ${home},
// ${workspace} for every root and ${temp} for every temporary directory.
func TestGlobVariables(t *testing.T) {
	t.Parallel()

	ctx := action.PathContext{OS: "linux", Home: "/home/alice", Env: map[string]string{"TMPDIR": "/scratch/alice/"}}

	roots := []string{"/home/alice/proj", "/srv/lib[1]"}

	m, err := NewMatcher(Sets{Builtin: builtinOf(t, ctx, roots[:1]), Paths: ctx, WorkspaceRoots: roots, Scopes: map[string][]string{
		"build": {"${workspace}/out/**", "${temp}/build/**"}, "notes": {"${home}/notes/*.md"},
	}})
	if err != nil {
		t.Fatal(err)
	}

	for path, scope := range map[string]string{
		"/home/alice/proj/out/a/b.o": "build", "/srv/lib[1]/out/x": "build", "/tmp/build/x": "build",
		"/var/tmp/build/x": "build", "/scratch/alice/build/x": "build", "/home/alice/notes/a.md": "notes",
		"/srv/lib1/out/x": "", "/home/alice/proj/src/a.c": "", "/home/alice/notes/sub/a.md": "", "/tmp/x": "",
	} {
		a := &action.Action{Kind: "file_write", Paths: []schema.PathRef{ref(path, "write", true)}}
		for _, name := range []string{"build", "notes"} {
			if got := m.Match(When{PathIn: OneOrMore{name}}, Subject{Action: a}); got != (name == scope) {
				t.Errorf("path_in %s on %s = %v, want %v", name, path, got, name == scope)
			}
		}
	}

	tmp := &action.Action{Kind: "file_write", Paths: []schema.PathRef{ref("/scratch/alice/x", "write", true)}}
	if !m.Match(When{PathGlob: []string{"/nowhere/**", "${temp}/*"}}, Subject{Action: tmp}) {
		t.Error("path_glob ${temp}/* does not match a file in $TMPDIR")
	}

	if got, err := m.MatchChecked(When{PathGlob: []string{"relative/**", "/srv/$X/**"}}, Subject{Action: tmp}); got || !errors.Is(err, ErrPattern) {
		t.Errorf("a path_glob that cannot be compiled: MatchChecked = %v, %v; want ErrPattern", got, err)
	}
}

// TestCommandExactCollapsesBlanksOutsideQuotes covers the normal form of command_exact.
func TestCommandExactCollapsesBlanksOutsideQuotes(t *testing.T) {
	t.Parallel()

	quoted := shell("echo  \"a  b\"\t 'c  d'  e\\  f", "read", nil, schema.Segment{Program: "echo", Class: "read"})
	s := Subject{Action: &quoted}

	for when, want := range map[string]bool{
		`{command_exact: "echo \"a  b\" 'c  d' e\\  f"}`: true,
		`{command_exact: "echo \"a b\" 'c  d' e\\  f"}`:  false,
		`{command_exact: "echo \"a  b\" 'c d' e\\  f"}`:  false,
		`{command_exact: "echo \"a  b\" 'c  d' e\\ f"}`:  false,
	} {
		if d, w := whenOf(t, matchDoc, when); matcherOf(t, d).Match(w, s) != want {
			t.Errorf("%s: Match = %v, want %v", when, !want, want)
		}
	}
}

// TestPatternCaps covers SEC-5: a regular expression longer than 1,024 characters or one
// RE2 refuses is reported as ErrPattern, never as a plain non-match, and an
// input over 64 KiB is reported as ErrSubject.
func TestPatternCaps(t *testing.T) {
	t.Parallel()

	m := matcherOf(t, mustParse(t, matchDoc))
	long := shell(strings.Repeat("a", 64<<10)+"needle", "unknown", nil, schema.Segment{Program: "a", Class: "unknown"})
	short := shell("aaa needle", "unknown", nil, schema.Segment{Program: "aaa", Class: "unknown"})

	tests := []struct {
		name    string
		regex   string
		a       *action.Action
		want    bool
		wantErr error
	}{
		{"short pattern, short input", "needle", &short, true, nil},
		{"input beyond 64 KiB is unknown", "needle", &long, false, ErrSubject},
		{"a prefix of 64 KiB is not read in its place", "^a+$", &long, false, ErrSubject},
		{"pattern of 1,024 characters", strings.Repeat("a?", 512), &short, true, nil},
		{"pattern of 1,025 characters", strings.Repeat("a?", 512) + "a", &short, false, ErrPattern},
		{"pattern RE2 refuses", "(?=needle)", &short, false, ErrPattern},
	}
	for _, tt := range tests {
		got, err := m.MatchChecked(When{CommandRegex: tt.regex}, Subject{Action: tt.a})
		if got != tt.want || !errors.Is(err, tt.wantErr) || (err != nil) != (tt.wantErr != nil) {
			t.Errorf("%s: MatchChecked = %v, %v; want %v, %v", tt.name, got, err, tt.want, tt.wantErr)
		}
	}

	mcp := subjects()["mcp"]
	if got, err := m.MatchChecked(When{MCP: &MCPMatcher{ArgMatches: map[string]string{"method": "(?!x)"}}}, mcp); got || !errors.Is(err, ErrPattern) {
		t.Errorf("an arg_matches pattern that RE2 refuses: MatchChecked = %v, %v; want ErrPattern", got, err)
	}

	mcp.Action.MCP.Args = nil // a projection without argument values
	if m.Match(When{MCP: &MCPMatcher{ArgEquals: map[string]any{"method": "squash"}}}, mcp) {
		t.Error("arg_equals matches without argument values")
	}
}

// TestArgumentPatternsRejectInvalidGlobs covers invalid patterns under OR and negation.
func TestArgumentPatternsRejectInvalidGlobs(t *testing.T) {
	t.Parallel()

	m := matcherOf(t, mustParse(t, matchDoc))
	a := shell("git push --force", "publish", nil, schema.Segment{Program: "git", Subcommand: "push"})
	s := Subject{Action: &a, Args: [][]string{{"push", "--force"}}}

	for _, tt := range []struct{ name, pattern string }{
		{"unclosed brace", "{--force"},
		{"oversized word", strings.Repeat("x", maxPatternBytes+1)},
		{"oversized run", strings.Repeat("x ", maxPatternBytes/2) + "x"},
		{"invalid run", "push {--force"},
		{"empty", ""},
		{"only blanks", " \t "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pattern := tt.pattern
			for _, patterns := range [][]string{{pattern}, {"missing", pattern}, {pattern, "missing"}} {
				w := When{Program: OneOrMore{"git"}, Subcommand: OneOrMore{"push"}, ArgsMatchNone: patterns}
				if m.Match(w, s) {
					t.Error("invalid args_match_none matched")
				}
				if m.Match(w, Subject{Action: &a, Args: [][]string{{}}}) {
					t.Error("invalid args_match_none matched a known empty argument list")
				}
			}
			for _, patterns := range [][]string{{"push", pattern}, {pattern, "push"}} {
				if m.Match(When{ArgsMatch: patterns}, s) {
					t.Error("args_match ignored an invalid alternative")
				}
			}
		})
	}

	for _, tt := range []struct {
		name string
		when When
	}{
		{"valid none", When{ArgsMatchNone: []string{"--delete*", "--env prod"}}},
		{"valid run", When{ArgsMatch: []string{"push --force"}}},
		{"boundary length", When{ArgsMatch: []string{strings.Repeat("*", maxPatternBytes)}}},
		{"boundary negated", When{ArgsMatchNone: []string{strings.Repeat("x", maxPatternBytes)}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if !m.Match(tt.when, s) {
				t.Error("valid argument condition did not match")
			}
		})
	}
}

// TestNewMatcherRefusesBadSets checks that a set that cannot be compiled yields no matcher.
func TestNewMatcherRefusesBadSets(t *testing.T) {
	t.Parallel()

	ctx := action.PathContext{OS: "linux", Home: "/home/alice"}
	builtin := builtinOf(t, ctx, nil)

	if _, err := NewMatcher(Sets{Builtin: builtin, Paths: ctx}); err != nil {
		t.Fatalf("the base sets are refused: %v", err)
	}

	for name, sets := range map[string]Sets{
		"no built-in scopes":     {Paths: ctx}, // secrets and workspace would be empty
		"relative scope glob":    {Builtin: builtin, Paths: ctx, Scopes: map[string][]string{"docs": {"docs/**"}}},
		"variable in scope glob": {Builtin: builtin, Paths: ctx, Scopes: map[string][]string{"docs": {"/srv/$X/**"}}},
		"tilde of another user":  {Builtin: builtin, Paths: ctx, Scopes: map[string][]string{"docs": {"~bob/**"}}},
		"built-in scope name":    {Builtin: builtin, Paths: ctx, Scopes: map[string][]string{"secrets": {"/nothing/**"}}},
		"host with a bare star":  {Builtin: builtin, Paths: ctx, Hosts: map[string][]string{"corp": {"api.example.com", "*example.com"}}},
		"host with a late star":  {Builtin: builtin, Paths: ctx, Hosts: map[string][]string{"corp": {"foo*.example.com"}}},
		"host with two stars":    {Builtin: builtin, Paths: ctx, Hosts: map[string][]string{"corp": {"**.example.com"}}},
		"host that is a star":    {Builtin: builtin, Paths: ctx, Hosts: map[string][]string{"corp": {"*"}}},
		"host with a scheme":     {Builtin: builtin, Paths: ctx, Hosts: map[string][]string{"corp": {"https://example.com"}}},
		"host with a port":       {Builtin: builtin, Paths: ctx, Hosts: map[string][]string{"corp": {"example.com:443"}}},
		"host with an end dot":   {Builtin: builtin, Paths: ctx, Hosts: map[string][]string{"corp": {"example.com."}}},
		"host not in A-labels":   {Builtin: builtin, Paths: ctx, Hosts: map[string][]string{"corp": {"b\u00fccher.example"}}},
		"bare IPv6 host":         {Builtin: builtin, Paths: ctx, Hosts: map[string][]string{"corp": {"2001:db8::1"}}},
		"unclosed IPv6 host":     {Builtin: builtin, Paths: ctx, Hosts: map[string][]string{"corp": {"[2001:db8::1"}}},
		"unknown host":           {Builtin: builtin, Paths: ctx, Hosts: map[string][]string{"corp": {hostUnknown}}},
		"empty host":             {Builtin: builtin, Paths: ctx, Hosts: map[string][]string{"corp": {""}}},
		"host over 253 bytes":    {Builtin: builtin, Paths: ctx, Hosts: map[string][]string{"corp": {strings.Repeat("a", 254)}}},
		"unknown zone":           {Builtin: builtin, Paths: ctx, Time: &Time{Zone: "Mars/Olympus"}},
		"bad hours":              {Builtin: builtin, Paths: ctx, Time: &Time{Windows: map[string]Window{"w": {Hours: "25:00-26:00"}}}},
		"bad weekday":            {Builtin: builtin, Paths: ctx, Time: &Time{Windows: map[string]Window{"w": {Weekdays: []string{"someday"}, Hours: "08:00-18:00"}}}},
		"bad freeze":             {Builtin: builtin, Paths: ctx, Time: &Time{Freezes: []Freeze{{Name: "f", From: "yesterday", To: "2026-12-03T09:00"}}}},
	} {
		if m, err := NewMatcher(sets); !errors.Is(err, ErrSets) || m != nil {
			t.Errorf("%s: NewMatcher = %v, %v; want no matcher and ErrSets", name, m, err)
		}
	}
}

// TestNewMatcherErrorsHoldNoPolicyText: the error of NewMatcher names neither the set nor the
// glob, host pattern or time value that it refuses, for every reason a glob is refused for.
func TestNewMatcherErrorsHoldNoPolicyText(t *testing.T) {
	t.Parallel()

	const name, text = "zq-name", "zq-text"

	ctx := action.PathContext{OS: "linux", Home: "/home/alice"}
	builtin := builtinOf(t, ctx, nil)
	bad := map[string]Sets{
		"host":    {Hosts: map[string][]string{name: {"*" + text}}},
		"zone":    {Time: &Time{Zone: text}},
		"hours":   {Time: &Time{Windows: map[string]Window{name: {Hours: text}}}},
		"weekday": {Time: &Time{Windows: map[string]Window{name: {Weekdays: []string{text}, Hours: "08:00-18:00"}}}},
		"freeze":  {Time: &Time{Freezes: []Freeze{{Name: name, From: text, To: text}}}},
	}

	for reason, glob := range map[string]string{
		"relative": text + "/**", "variable": "/$" + text, "tilde": "~" + text, "class": "/" + text + "[z", "brace": "/{" + text,
		"alternatives": "/" + text + strings.Repeat("{a,b}", 7), "too long": "/" + text + strings.Repeat("x", action.MaxGlobBytes),
	} {
		bad["scope, "+reason] = Sets{Scopes: map[string][]string{name: {glob}}}
		bad["scope guard, "+reason] = Sets{Scopes: map[string][]string{action.ScopeGuard: {glob}}}
	}

	for reason, sets := range bad {
		sets.Builtin, sets.Paths = builtin, ctx

		_, err := NewMatcher(sets)
		if !errors.Is(err, ErrSets) {
			t.Errorf("%s: NewMatcher = %v, want ErrSets", reason, err)
		} else if strings.Contains(err.Error(), "zq-") {
			t.Errorf("%s: the error holds text of the policy: %v", reason, err)
		}
	}
}

// TestMatcherKeysFollowTheSchema ties the key list of TestMatchEveryKey to the When type, so a
// key the schema defines cannot lack cases, and pins its length to the 37 rows of the matcher
// table of policy-language A.3.2.
func TestMatcherKeysFollowTheSchema(t *testing.T) {
	t.Parallel()

	var keys []string

	var walk func(prefix string, typ reflect.Type)
	walk = func(prefix string, typ reflect.Type) {
		for i := range typ.NumField() {
			f := typ.Field(i)
			key, _, _ := strings.Cut(f.Tag.Get("json"), ",")

			if slices.Contains([]string{"mcp", "session", "time"}, key) {
				walk(key+".", f.Type.Elem())
				continue
			}

			keys = append(keys, prefix+key)
		}
	}
	walk("", reflect.TypeFor[When]())

	want := slices.Sorted(slices.Values(matcherKeys()))
	if slices.Sort(keys); !slices.Equal(keys, want) {
		t.Errorf("the keys of When are %v, the cases cover %v", keys, want)
	}

	if len(want) != 37 {
		t.Errorf("the cases cover %d keys, the matcher table of A.3.2 has 37 rows", len(want))
	}
}

// TestPathGlobIsCompiledOnce: a path_glob is compiled on its first use and then read from the
// matcher, and "~" is the home directory resolved by NewMatcher, so Match does no I/O for it.
func TestPathGlobIsCompiledOnce(t *testing.T) {
	t.Parallel()

	m := matcherOf(t, mustParse(t, matchDoc))

	first, errFirst := m.pathGlobs("~/notes/**")
	second, errSecond := m.pathGlobs("~/notes/**")

	if errFirst != nil || errSecond != nil || len(first) != 1 || len(second) != 1 || first[0] != second[0] {
		t.Fatalf("pathGlobs = %v, %v and %v, %v; want one glob, compiled once", first, errFirst, second, errSecond)
	}

	if !first[0].Match("/home/alice/notes/a/b.md") || first[0].Match("/home/bob/notes/a.md") {
		t.Error("~ is not the home directory /home/alice")
	}
}

// TestOverCapValuesAreUnknown: a value longer than the 64 KiB of SEC-5 that a pattern would be
// matched against is unknown. MatchChecked reports ErrSubject, Match does not hold, and the
// prefix of the value is never matched in its place.
func TestOverCapValuesAreUnknown(t *testing.T) {
	t.Parallel()

	m := matcherOf(t, mustParse(t, matchDoc))
	huge := strings.Repeat("a", maxSubjectBytes)

	command := shell(huge+" && rm -rf /", "destructive", nil, schema.Segment{Program: "rm", Class: "destructive"})
	branch := shell("git push", "publish", nil, schema.Segment{Program: "git", Subcommand: "push"})
	branch.Repo.Branch = "release/" + huge
	program := shell(huge+"x", "unknown", nil, schema.Segment{Program: huge + "x"})
	push := subjects()["push"]
	mcp := subjects()["mcp"]
	call := *mcp.Action.MCP
	call.Args = json.RawMessage(`{"method":"` + huge + `a"}`)
	mcpCall := *mcp.Action
	mcpCall.MCP = &call

	for _, tt := range []struct {
		name string
		when When
		s    Subject
	}{
		{"command_regex after the cap", When{CommandRegex: "rm -rf"}, Subject{Action: &command}},
		{"anchored glob on a prefix", When{Branch: []string{"release/*"}}, Subject{Action: &branch}},
		{"program glob", When{Program: OneOrMore{"a*"}}, Subject{Action: &program}},
		{"args_match_none", When{ArgsMatchNone: []string{"--force"}}, Subject{Action: push.Action, Args: [][]string{{}, {huge + "b"}}}},
		{"mcp.arg_matches", When{MCP: &MCPMatcher{ArgMatches: map[string]string{"method": "^a"}}}, Subject{Action: &mcpCall}},
	} {
		got, err := m.MatchChecked(tt.when, tt.s)
		if got || !errors.Is(err, ErrSubject) || m.Match(tt.when, tt.s) {
			t.Errorf("%s: MatchChecked = %v, %v; want false and ErrSubject", tt.name, got, err)
		}
	}

	if got, err := m.MatchChecked(When{Class: OneOrMore{"destructive"}}, Subject{Action: &command}); !got || err != nil {
		t.Errorf("a key that reads no long value: MatchChecked = %v, %v; want true", got, err)
	}
}

// TestUndefinedNamesAreErrors: a scope, host set, freeze or window that no document defines is
// reported by MatchChecked, so path_not_in, host_not_in and time.outside cannot hold for it
// vacuously. Validation refuses such a policy first (POL-E011).
func TestUndefinedNamesAreErrors(t *testing.T) {
	t.Parallel()

	d := mustParse(t, matchDoc)
	ctx := action.PathContext{OS: "linux", Home: "/home/alice"}

	m, err := NewMatcher(Sets{
		Builtin: builtinOf(t, ctx, nil), Paths: ctx, Scopes: map[string][]string{"docs": {}},
		Hosts: map[string][]string{"corp": d.Hosts["corp"], "none": {}}, Time: d.Time,
	})
	if err != nil {
		t.Fatal(err)
	}

	push := subjects()["push"]
	push.Now = instant(t, monday)

	for _, w := range []When{
		{PathNotIn: OneOrMore{"workspace", "nosuch"}},
		{PathIn: OneOrMore{"nosuch"}},
		{HostNotIn: OneOrMore{"nosuch"}},
		{HostAnyIn: OneOrMore{"corp", "nosuch"}},
		{Time: &TimeMatcher{Outside: OneOrMore{"nosuch"}}},
		{Time: &TimeMatcher{InFreeze: OneOrMore{"nosuch"}}},
	} {
		if got, err := m.MatchChecked(w, push); got || !errors.Is(err, ErrUndefined) {
			t.Errorf("%+v: MatchChecked = %v, %v; want false and ErrUndefined", w, got, err)
		}
	}

	cat := subjects()["cat"]
	cat.Now = push.Now

	for _, tt := range []struct {
		w When
		s Subject
	}{
		{When{PathNotIn: OneOrMore{"secrets", "docs"}}, cat},
		{When{HostNotIn: OneOrMore{"none"}}, push},
		{When{Time: &TimeMatcher{Outside: OneOrMore{"night"}}}, push},
	} {
		if got, err := m.MatchChecked(tt.w, tt.s); !got || err != nil {
			t.Errorf("%+v: MatchChecked = %v, %v; want true", tt.w, got, err)
		}
	}
}

// TestInvalidMatcherPatternsRefusedByValidation checks the public validation boundary,
// rather than treating Match's false result as rejection of an invalid policy.
func TestInvalidMatcherPatternsRefusedByValidation(t *testing.T) {
	t.Parallel()

	long := strconv.Quote(strings.Repeat("x", maxPatternBytes+1))
	cases := []struct{ name, when, code string }{
		{"negated glob", `{program: git, subcommand: push, args_match_none: ["{--force"]}`, CodeGlob},
		{"positive glob alternative", `{args_match: ["*", "{--force"]}`, CodeGlob},
		{"negated glob alternative", `{args_match_none: ["--delete", "{--force"]}`, CodeGlob},
		{"oversized glob", `{args_match_none: [` + long + `]}`, CodeSchema},
		{"oversized regex", `{command_regex: ` + long + `}`, CodeSchema},
		{"non-RE2 regex", `{command_regex: "(?=push)"}`, CodeRegex},
		{"path glob alternative", `{path_glob: ["/**", "/{unclosed"]}`, CodeGlob},
		{"MCP regex", `{mcp: {arg_matches: {method: "(?=push)"}}}`, CodeRegex},
	}
	for _, tt := range cases {
		for _, decision := range []string{"auto", "blocked"} {
			t.Run(tt.name+"/"+decision, func(t *testing.T) {
				data := head + rules(rule("invalid-pattern", tt.when, decision))
				result := Validate([]Input{{Data: []byte(data), File: "policy.yaml", Layer: LayerUser}},
					CheckOptions{Checks: ValidateOptions{Today: "2026-11-23"}})
				if result.SchemaOK != (tt.code != CodeSchema) || result.Valid || result.ExitCode != 1 || result.Errors == 0 {
					t.Fatalf("want invalid policy refused at the expected validation stage; schema=%v valid=%v exit=%d errors=%d",
						result.SchemaOK, result.Valid, result.ExitCode, result.Errors)
				}
				if !slices.ContainsFunc(result.Diagnostics, func(d Diagnostic) bool { return d.Code == tt.code }) {
					t.Errorf("missing diagnostic %s", tt.code)
				}
			})
		}
	}
}

// TestMatchRejectsInvalidAlternatives checks that OR cannot hide a compile failure.
func TestMatchRejectsInvalidAlternatives(t *testing.T) {
	t.Parallel()
	m := matcherOf(t, mustParse(t, matchDoc))
	for _, tt := range []struct {
		name    string
		when    When
		subject string
	}{
		{"program", When{Program: OneOrMore{"*", "{unclosed"}}, "push"},
		{"path", When{PathGlob: []string{"/**", "/{unclosed"}}, "cat"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if m.Match(tt.when, subjects()[tt.subject]) {
				t.Error("invalid alternative was silently ignored")
			}
		})
	}
}

// TestMatchChecked reports invalid patterns before inspecting action fields.
func TestMatchChecked(t *testing.T) {
	t.Parallel()
	m := matcherOf(t, mustParse(t, matchDoc))
	for _, field := range []struct {
		name string
		when func(string) When
	}{
		{"native_tool", func(p string) When { return When{NativeTool: OneOrMore{"*", p}} }},
		{"program", func(p string) When { return When{Program: OneOrMore{"*", p}} }},
		{"subcommand", func(p string) When { return When{Subcommand: OneOrMore{"*", p}} }},
		{"args_match", func(p string) When { return When{ArgsMatch: []string{"*", p}} }},
		{"args_match_none", func(p string) When { return When{ArgsMatchNone: []string{"missing", p}} }},
		{"repo", func(p string) When { return When{Repo: []string{"**", p}} }},
		{"branch", func(p string) When { return When{Branch: []string{"**", p}} }},
		{"path_glob", func(p string) When { return When{PathGlob: []string{"/**", "/" + p}} }},
		{"command_regex", func(p string) When { return When{CommandRegex: p} }},
		{"mcp.server", func(p string) When { return When{MCP: &MCPMatcher{Server: OneOrMore{"*", p}}} }},
		{"mcp.tool", func(p string) When { return When{MCP: &MCPMatcher{Tool: OneOrMore{"*", p}}} }},
		{"mcp.arg_matches", func(p string) When {
			return When{MCP: &MCPMatcher{ArgMatches: map[string]string{"method": p}}}
		}},
	} {
		t.Run(field.name, func(t *testing.T) {
			bad := "{unclosed"
			if field.name == "command_regex" || field.name == "mcp.arg_matches" {
				bad = "(?=push)"
			}
			for _, pattern := range []string{bad, strings.Repeat("x", maxPatternBytes+1)} {
				for _, s := range []Subject{{}, subjects()["push"], subjects()["cat"], subjects()["mcp"]} {
					got, err := m.MatchChecked(field.when(pattern), s)
					if got || !errors.Is(err, ErrPattern) {
						t.Fatalf("invalid pattern: match=%v error=%v", got, err)
					}
					if strings.Contains(err.Error(), pattern) {
						t.Error("error echoes pattern")
					}
				}
			}
		})
	}
	for _, pattern := range []string{"relative/**", "/srv/$X/**", "/" + strings.Repeat("{a,b}", 7)} {
		if got, err := m.MatchChecked(When{PathGlob: []string{"/**", pattern}}, subjects()["cat"]); got || !errors.Is(err, ErrPattern) {
			t.Errorf("path compiler failure: match=%v error=%v", got, err)
		}
	}
	for _, tt := range []struct {
		when When
		want bool
	}{
		{When{Program: OneOrMore{"git"}}, true},
		{When{Program: OneOrMore{"missing"}}, false},
		{When{CommandRegex: strings.Repeat("a?", maxPatternBytes/2)}, true},
		{When{ArgsMatch: []string{strings.Repeat("*", maxPatternBytes)}}, true},
	} {
		if got, err := m.MatchChecked(tt.when, subjects()["push"]); err != nil || got != tt.want {
			t.Errorf("valid pattern: match=%v want=%v error=%v", got, tt.want, err)
		}
	}
}

// TestAppliesTo covers the overlay selection of A.2.2 (PR-29).
func TestAppliesTo(t *testing.T) {
	t.Parallel()

	m := matcherOf(t, mustParse(t, matchDoc))
	member := func(remote string, teams ...string) *action.Action {
		a := &action.Action{Kind: "shell", Repo: schema.Repo{Remote: remote}}
		if teams != nil {
			a.Identity = &schema.Identity{Teams: teams}
		}

		return a
	}

	tests := []struct {
		name string
		to   *AppliesTo
		a    *action.Action
		want bool
	}{
		{"no applies_to", nil, member("github.com/acme/web"), true},
		{"empty applies_to", &AppliesTo{}, member("github.com/acme/web"), true},
		{"one of the teams", &AppliesTo{Teams: []string{"payments", "platform"}}, member("github.com/acme/web", "web", "platform"), true},
		{"none of the teams", &AppliesTo{Teams: []string{"payments"}}, member("github.com/acme/web", "web"), false},
		{"not enrolled", &AppliesTo{Teams: []string{"payments"}}, member("github.com/acme/web"), false},
		{"repository glob", &AppliesTo{Repos: []string{"github.com/acme/payments-*"}}, member("github.com/acme/payments-api"), true},
		{"repository glob, other repository", &AppliesTo{Repos: []string{"github.com/acme/payments-*"}}, member("github.com/acme/web"), false},
		{"negated class does not cross a slash", &AppliesTo{Repos: []string{"github.com/acme[!_]*"}}, member("github.com/acme/web"), false},
		{"team and repository", &AppliesTo{Teams: []string{"web"}, Repos: []string{"github.com/acme/*"}}, member("github.com/acme/web", "web"), true},
		{"team without repository", &AppliesTo{Teams: []string{"web"}, Repos: []string{"github.com/acme/api"}}, member("github.com/acme/web", "web"), false},
		{"repository without team", &AppliesTo{Teams: []string{"api"}, Repos: []string{"github.com/acme/*"}}, member("github.com/acme/web", "web"), false},
		{"local repository, literal", &AppliesTo{Repos: []string{"<local>"}}, member(action.RemoteLocal), true},
		{"local repository, glob", &AppliesTo{Repos: []string{"**", "*"}}, member(action.RemoteLocal), false},
		{"no repository", &AppliesTo{Repos: []string{"**", "<local>"}}, member(action.RemoteNone), false},
		{"no action", &AppliesTo{}, nil, false},
	}
	for _, tt := range tests {
		if got := m.Applies(tt.to, tt.a); got != tt.want {
			t.Errorf("%s: Applies = %v, want %v", tt.name, got, tt.want)
		}
	}
}
