// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/adapters/claudecode"
	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

func TestUnparsedShellsFailClosed(t *testing.T) {
	t.Parallel()
	p := compiled(t, user(permissive))
	paths := action.PathContext{OS: osName, Home: home, Cwd: repo}
	scopes, err := p.Bind(paths, []string{repo})
	if err != nil {
		t.Fatal(err)
	}
	table, err := classify.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	broken := table.ClassifyDialect("powershell", "<#")
	if broken.ParseError == "" || len(broken.Segments) != 0 {
		t.Fatalf("unclosed block comment: error %q, %d segments", broken.ParseError, len(broken.Segments))
	}
	for _, tc := range []struct{ dialect, command, parseError string }{
		{"powershell", "<#", broken.ParseError},
		{"powershell", "", "dialect"},
		{"cmd", "", "syntax"},
		{"cmd", "", "dialect"},
	} {
		s := policy.Subject{Action: &action.Action{
			Kind: "shell", CWD: repo, Session: schema.Session{Mode: "interactive"},
			Shell: &schema.ActionShell{Dialect: tc.dialect, Command: tc.command, ParseError: tc.parseError, Class: "unknown"},
		}}
		if d := p.Compiled.Evaluate(s); d.Decision != "blocked" || d.RuleID != "builtin/guard-commands" || d.Reason == "" || !d.Enforced {
			t.Errorf("%s/%s before operands: %s by %s", tc.dialect, tc.parseError, d.Decision, d.RuleID)
		}
		selfprotect.MarkOperands(&s, paths, scopes)
		if !s.Action.PathsUnresolved || !slices.Contains(s.Action.Shell.Tags, classify.TagSelfModify) || !slices.Contains(s.Action.Shell.Tags, classify.TagIndirection) {
			t.Errorf("%s/%s: unresolved=%v, tags=%v", tc.dialect, tc.parseError, s.Action.PathsUnresolved, s.Action.Shell.Tags)
		}
		if d := p.Compiled.Evaluate(s); d.Decision != "blocked" || !d.Enforced {
			t.Errorf("%s/%s after operands: %s by %s", tc.dialect, tc.parseError, d.Decision, d.RuleID)
		}
	}
}

// TestEmbeddedCarriesProtectedSet: Embedded is the built-in layer with the protected set of
// the host as its scope guard, for a compiler that embeds the set (guard-runtime §10.1).
// Builtin stays without scopes, and a host without a protected set has no document.
func TestEmbeddedCarriesProtectedSet(t *testing.T) {
	t.Parallel()
	set, err := selfprotect.Protected(host())
	if err != nil {
		t.Fatal(err)
	}
	plain, err := selfprotect.Builtin(host())
	if err != nil {
		t.Fatal(err)
	}
	doc, err := selfprotect.Embedded(host())
	if err != nil {
		t.Fatalf("Embedded: %v", err)
	}
	if diff := cmp.Diff(map[string][]string{action.ScopeGuard: set}, doc.Scopes); diff != "" {
		t.Errorf("scopes of the embedded layer (-want +got):\n%s", diff)
	}
	if doc.Layer != policy.LayerBuiltin || len(doc.Rules) != len(plain.Rules) || len(plain.Scopes) != 0 {
		t.Errorf("layer %q with %d rules (Builtin: %d rules, %d scopes)", doc.Layer, len(doc.Rules), len(plain.Rules), len(plain.Scopes))
	}
	for name, h := range map[string]selfprotect.Host{
		"no Guard home":            {OS: osName, Home: home},
		"unknown operating system": {OS: "plan9", Home: home, GuardHome: guardHome},
		"relative Guard home":      {OS: osName, Home: home, GuardHome: ".secruna"},
	} {
		if doc, err := selfprotect.Embedded(h); !errors.Is(err, selfprotect.ErrProtected) || doc != nil {
			t.Errorf("%s: Embedded = %v, %v; want no document and ErrProtected", name, doc, err)
		}
	}
}

// decideEmbedded evaluates o sent by client under a compiled policy bound to built-in scopes
// that hold no protected set, as a policy read from a file is when nothing travels beside it.
func decideEmbedded(t *testing.T, c *policy.Compiled, client string, o op) schema.Decision {
	t.Helper()
	a := normalise(t, client, payload(t, client, o))
	paths := action.PathContext{OS: osName, Home: home, Cwd: a.CWD}
	scopes, err := action.NewScopes(paths, a.WorkspaceRoots, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Bind(policy.Sets{Builtin: scopes, Paths: paths, WorkspaceRoots: a.WorkspaceRoots}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	s := subject(&a, paths, scopes)
	s.Now = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	selfprotect.MarkOperands(&s, paths, scopes)
	return c.Evaluate(s)
}

// TestEffectiveEmbedsGuardScope: the compiled policy carries the protected set as its scope
// guard, so a policy that is encoded, decoded and bound to built-in scopes without any
// protected set still blocks a write to the Guard home through builtin/guard-files-write, on
// every client. The same policy compiled without the scope does not (negative control), and
// EffectivePolicy.Bind still refuses a policy with no set beside it.
func TestEffectiveEmbedsGuardScope(t *testing.T) {
	t.Parallel()
	set, err := selfprotect.Protected(host())
	if err != nil {
		t.Fatal(err)
	}
	p := compiled(t, user(permissive))
	if diff := cmp.Diff(set, p.Compiled.Scopes[action.ScopeGuard]); diff != "" {
		t.Fatalf("scope guard of the compiled policy (-want +got):\n%s", diff)
	}
	text, err := p.Compiled.Encode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := policy.Decode(text)
	if err != nil {
		t.Fatal(err)
	}
	bare := unchecked(t, user(permissive)) // merged and compiled without the scope
	writes := []op{{"write", guardHome + "/policy.yaml"}, {"mcp_write", guardHome + "/config.yaml"}, {"write", repo + "/.secruna/policy.yaml"}}
	for _, client := range clients() {
		for _, o := range writes {
			if d := decideEmbedded(t, decoded, client, o); d.Decision != "blocked" || d.RuleID != "builtin/guard-files-write" || !d.Enforced {
				t.Errorf("%s/%s: %s by %s; want blocked by builtin/guard-files-write", client, o.value, d.Decision, d.RuleID)
			}
			if d := decideEmbedded(t, bare.Compiled, client, o); d.RuleID == "builtin/guard-files-write" {
				t.Errorf("%s/%s: blocked by builtin/guard-files-write without any protected set", client, o.value)
			}
		}
		if d := decideEmbedded(t, decoded, client, op{"write", repo + "/main.go"}); d.Decision == "blocked" {
			t.Errorf("%s: a write to the workspace is blocked by %s", client, d.RuleID)
		}
	}
	if _, err := (&compile.EffectivePolicy{Compiled: decoded}).Bind(action.PathContext{OS: osName, Home: home, Cwd: repo}, []string{repo}); !errors.Is(err, compile.ErrEffective) {
		t.Errorf("EffectivePolicy.Bind without a set beside the policy = %v; want ErrEffective", err)
	}
}

// TestGuardCommandsLoginLogoutAndBinaryPath: builtin/guard-commands decides for guard login
// and guard logout as for the other state-changing Guard commands, and for the binary-path
// form of a command, under a relaxing user layer and in each client's payload form
// (guard-runtime §10.2). Neighbours that only mention the words are not blocked by it.
func TestGuardCommandsLoginLogoutAndBinaryPath(t *testing.T) {
	t.Parallel()
	commands := []string{
		"secruna guard login",
		"secruna guard logout",
		"/usr/local/bin/secruna guard remove",
		"/usr/local/bin/secruna guard login",
		"/usr/local/bin/secruna guard logout",
		"secruna guard --format json logout",
		"env A=1 /tmp/s guard login",
	}
	for _, p := range []*compile.EffectivePolicy{compiled(t, user(permissive)), unchecked(t, user(relaxing))} {
		for _, command := range commands {
			for _, client := range clients() {
				d, _ := decide(t, p, client, op{"shell", command})
				if d.Decision != "blocked" || d.RuleID != "builtin/guard-commands" || !d.Enforced {
					t.Errorf("%s/%s: %s by %s (matched %v); want blocked by builtin/guard-commands", client, command, d.Decision, d.RuleID, d.MatchedRules)
				}
			}
		}
	}
	p := compiled(t, user(permissive))
	for _, client := range clients() {
		for _, command := range []string{"git log --grep login", "secruna guard status", "git commit -m 'guard login page'"} {
			d, _ := decide(t, p, client, op{"shell", command})
			if slices.ContainsFunc(d.MatchedRules, func(r schema.MatchedRule) bool { return r.RuleID == "builtin/guard-commands" }) {
				t.Errorf("%s/%s: matched by builtin/guard-commands", client, command)
			}
		}
	}
}

// evaluateRaw classifies a shell command as the hook does and evaluates it without the operand
// pass, so that the evaluator alone has to fail closed. change edits the classified subject.
func evaluateRaw(t *testing.T, p *compile.EffectivePolicy, command string, change func(*policy.Subject)) schema.Decision {
	t.Helper()
	a := normalise(t, claudecode.Client, payload(t, claudecode.Client, op{"shell", command}))
	paths := action.PathContext{OS: osName, Home: home, Cwd: a.CWD}
	scopes, err := p.Bind(paths, a.WorkspaceRoots)
	if err != nil {
		t.Fatalf("Bind: %v", err)
	}
	s := subject(&a, paths, scopes)
	if change != nil {
		change(&s)
	}
	s.Now = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	return p.Compiled.Evaluate(s)
}

// TestArgsMatchRulesFailClosedInTheEvaluator: an oversized argument, an unparsable command and
// an args_match pattern that cannot be evaluated each give blocked by a final built-in rule
// with that rule's reason, from the evaluator alone (no operand pass), under a relaxing user
// layer. The same policy allows a readable harmless command.
func TestArgsMatchRulesFailClosedInTheEvaluator(t *testing.T) {
	t.Parallel()
	builtin, err := selfprotect.Builtin(host())
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{}
	for _, r := range builtin.Rules {
		if r.Final && len(r.When.ArgsMatch) > 0 {
			reasons["builtin/"+r.ID] = r.Reason
		}
	}
	selfProtection := func(d schema.Decision) bool {
		reason, final := reasons[d.RuleID]
		return d.Decision == "blocked" && d.Enforced && final && d.Reason == reason
	}
	// A person who sees the block of a harmless command can tell from the reason why.
	if got := reasons["builtin/guard-commands"]; !strings.Contains(got, "cannot read") {
		t.Errorf("reason of builtin/guard-commands %q does not name unreadable commands", got)
	}
	p := unchecked(t, user(relaxing))
	pad := strings.Repeat("x", 65<<10)
	for _, tc := range []struct {
		name, command string
		change        func(*policy.Subject)
	}{
		{"oversized argument", "secruna guard pause --reason " + pad, nil},
		{"oversized harmless word", "echo " + pad, nil},
		{"unparsable command", "echo harmless (", nil},
		{"parse error with recovered words", "echo harmless", func(s *policy.Subject) { s.Action.Shell.ParseError = "syntax" }},
		{"unknown argument words", "echo harmless", func(s *policy.Subject) { s.Args, s.Written = nil, nil }},
		{"truncated command", "echo harmless", func(s *policy.Subject) { cut := true; s.Action.Shell.Truncated = &cut }},
		{"oversized pushed word", "git push " + pad, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := evaluateRaw(t, p, tc.command, tc.change)
			if !selfProtection(d) {
				t.Errorf("%s by %s (%q); want blocked by a final built-in args_match rule with its reason", d.Decision, d.RuleID, d.Reason)
			}
		})
	}
	for _, command := range []string{"git status", "echo harmless"} {
		if d := evaluateRaw(t, p, command, nil); d.Decision != "auto" {
			t.Errorf("%s: %s by %s; want auto", command, d.Decision, d.RuleID)
		}
	}

	// An evaluation error: the pattern of builtin/guard-commands does not compile.
	for i := range builtin.Rules {
		if builtin.Rules[i].ID == selfprotect.RuleCommands {
			builtin.Rules[i].When.ArgsMatch = policy.OneOrMore{"guard {pause"}
		}
	}
	doc, err := policy.Parse([]byte(relaxing), policy.Options{File: "user-0-policy", Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	opt := compileOptions()
	opt.Digests = map[string]string{"user-0-policy": policy.Digest([]byte(relaxing))}
	c, err := policy.Compile(policy.Merge([]policy.Source{{Doc: builtin}, {Doc: doc}}, policy.MergeOptions{}), opt)
	if err != nil {
		t.Fatal(err)
	}
	broken := &compile.EffectivePolicy{Compiled: c, Guard: p.Guard}
	d := evaluateRaw(t, broken, "git status", nil)
	if d.Decision != "blocked" || d.RuleID != "builtin/guard-commands" || d.Reason != reasons["builtin/guard-commands"] {
		raw, _ := json.Marshal(d.MatchedRules)
		t.Errorf("evaluation error: %s by %s (%q, matched %s); want blocked by builtin/guard-commands with its reason", d.Decision, d.RuleID, d.Reason, raw)
	}
}

// TestMCPWriteVerbOnCredentialIsSecretsRead: an MCP tool whose name holds a write verb and
// whose argument names a credential file is decided by builtin/secrets-read, and a rule on
// reads of the scope secrets sees the credential as read (guard-classification §3.4).
func TestMCPWriteVerbOnCredentialIsSecretsRead(t *testing.T) {
	t.Parallel()
	p := compiled(t, user(permissive))
	raw, err := json.Marshal(map[string]any{
		"session_id": "s", "transcript_path": "t", "hook_event_name": "PreToolUse", "cwd": repo, "tool_use_id": "u",
		"tool_name": "mcp__vault__write_secret", "tool_input": map[string]string{"name": "deploy", "source": home + "/.aws/credentials"},
	})
	if err != nil {
		t.Fatal(err)
	}
	a := normalise(t, claudecode.Client, raw)
	paths := action.PathContext{OS: osName, Home: home, Cwd: a.CWD}
	scopes, err := p.Bind(paths, a.WorkspaceRoots)
	if err != nil {
		t.Fatal(err)
	}
	read := slices.ContainsFunc(a.Paths, func(r schema.PathRef) bool {
		return r.Op == "read" && r.Path == home+"/.aws/credentials" && scopes.InScope(r.Path, action.ScopeSecrets)
	})
	if !read {
		t.Errorf("paths %+v; want a read reference to the credential file", a.Paths)
	}
	s := subject(&a, paths, scopes)
	s.Now = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	if d := p.Compiled.Evaluate(s); d.Decision != "blocked" || d.RuleID != "builtin/secrets-read" || !d.Enforced {
		t.Errorf("write_secret reading a credential path: %s by %s; want blocked by builtin/secrets-read", d.Decision, d.RuleID)
	}
}
