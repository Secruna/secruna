// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"errors"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

// A built-in layer and a user layer that allows everything, for the self-protection tests: a
// write into the scope guard and a state-changing Guard command are blocked by final rules.
const (
	selfBuiltinDoc = `version: 1
name: builtin
rules:
  - id: guard-files-write
    when: {kind: [file_write, shell, mcp_call], path_any_in: guard, path_op: write}
    then: blocked
    final: true
    reason: "Guard's own files are protected by Guard."
  - id: guard-commands
    when: {kind: shell, args_match: ["guard {pause,remove}"]}
    then: blocked
    final: true
    reason: "Commands that change Guard's state are run by a person, not by an agent."
`
	selfUserDoc = `version: 1
name: alice
mode: enforce
defaults:
  shell: {read: auto, local: auto, publish: auto, outbound: auto, unknown: auto}
  file_write: {in_workspace: auto, elsewhere: auto}
rules:
  - {id: allow-shell, when: {kind: shell}, then: auto, reason: "relax"}
  - {id: allow-status, when: {kind: shell, args_match: ["guard status"]}, then: auto, reason: "relax"}
  - {id: allow-writes, when: {kind: file_write}, then: auto, reason: "relax"}
`
	selfCommandsReason = "Commands that change Guard's state are run by a person, not by an agent."
	selfGuardHome      = "/home/alice/.secruna"
)

// selfNow is the fixed time of the self-protection tests.
func selfNow() time.Time { return time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC) }

// selfEffective merges the two layers without the semantic checks, as a policy that reached
// the evaluator from a cache file.
func selfEffective(t *testing.T, change func(builtin *Document)) *Effective {
	t.Helper()

	builtin, err := Parse([]byte(selfBuiltinDoc), Options{File: "builtin", Layer: LayerBuiltin})
	if err != nil {
		t.Fatal(err)
	}

	user, err := Parse([]byte(selfUserDoc), Options{File: "user", Layer: LayerUser})
	if err != nil {
		t.Fatal(err)
	}

	if change != nil {
		change(builtin)
	}

	return Merge([]Source{{Doc: builtin}, {Doc: user}}, MergeOptions{})
}

// selfSets are the sets of a device whose built-in scopes hold no protected set.
func selfSets(t *testing.T) Sets {
	t.Helper()

	ctx := action.PathContext{OS: "linux", Home: "/home/alice"}

	return Sets{Builtin: builtinOf(t, ctx, []string{"/home/alice/src/app"}), Paths: ctx, WorkspaceRoots: []string{"/home/alice/src/app"}}
}

func selfWrite(path string) Subject {
	a := act("file_write", "interactive", "")
	a.Paths = []schema.PathRef{ref(path, "write", true)}

	return Subject{Action: a, Now: selfNow()}
}

func TestGuardScopeUnion(t *testing.T) {
	t.Parallel()
	sets := selfSets(t)
	var err error
	sets.Builtin, err = action.NewScopes(sets.Paths, sets.WorkspaceRoots, []string{"/current/**"})
	if err != nil {
		t.Fatal(err)
	}
	sets.Scopes = map[string][]string{action.ScopeGuard: {"/caller/**"}}
	e := selfEffective(t, nil)
	e.Scopes[action.ScopeGuard] = []string{"/cached/**"}
	p, err := NewPolicy(e, sets)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path string
		in   bool
	}{
		{"/current/hooks.json", true},
		{"/cached/policy.yaml", true},
		{"/caller/config.yaml", true},
		{"/other/main.go", false},
	} {
		s := selfWrite(tc.path)
		for _, matcher := range p.matchers {
			for _, test := range []struct {
				when When
				want bool
			}{
				{When{PathIn: OneOrMore{action.ScopeGuard}}, tc.in},
				{When{PathAnyIn: OneOrMore{action.ScopeGuard}}, tc.in},
				{When{PathNotIn: OneOrMore{action.ScopeGuard}}, !tc.in},
			} {
				if got, err := matcher.MatchChecked(test.when, s); err != nil || got != test.want {
					t.Errorf("%s, %+v: %v, %v; want %v", tc.path, test.when, got, err, test.want)
				}
			}
		}
		d := Evaluate(s, p)
		if tc.in && (d.Decision != "blocked" || d.RuleID != "builtin/guard-files-write") || !tc.in && d.Decision != "auto" {
			t.Errorf("%s: %s by %s", tc.path, d.Decision, d.RuleID)
		}
	}
}

func TestArgsMatchParseErrorsAcrossDialects(t *testing.T) {
	t.Parallel()
	p, err := NewPolicy(selfEffective(t, nil), selfSets(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, dialect := range []string{"posix", "powershell", "cmd"} {
		for _, parseError := range []string{"syntax", "limit", "dialect"} {
			for _, segments := range []bool{false, true} {
				s := selfShell("echo", "hello")
				s.Action.Shell.Dialect, s.Action.Shell.ParseError = dialect, parseError
				if !segments {
					s.Action.Shell.Segments, s.Args, s.Written = nil, nil, nil
				}
				// The adapter's dialect marker is not a syntax error; the operand pass
				// can supply parsed segments for it. No segments means still unknown.
				known := dialect != "posix" && parseError == "dialect" && segments
				_, err := p.matchers[0].MatchChecked(When{ArgsMatch: OneOrMore{"guard pause"}}, s)
				if known && err != nil || !known && !errors.Is(err, ErrArgs) {
					t.Errorf("%s/%s/segments=%v: error %v", dialect, parseError, segments, err)
				}
				d := Evaluate(s, p)
				if known && d.Decision != "auto" || !known && (d.Decision != "blocked" || d.RuleID != "builtin/guard-commands" || d.Reason != selfCommandsReason || !d.Enforced) {
					t.Errorf("%s/%s/segments=%v: %s by %s (%q)", dialect, parseError, segments, d.Decision, d.RuleID, d.Reason)
				}
			}
		}
	}
}

func TestArgsMatchAbsentShellDataFailsClosed(t *testing.T) {
	t.Parallel()
	p, err := NewPolicy(selfEffective(t, nil), selfSets(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, dialect := range []string{"posix", "powershell", "cmd"} {
		for _, absent := range []bool{false, true} {
			s := selfShell("secruna", "guard", "pause")
			s.Action.Shell.Dialect = dialect
			s.Action.Shell.Segments, s.Args, s.Written = nil, nil, nil
			if absent {
				s.Action.Shell = nil
			}
			for _, when := range []When{
				{ArgsMatch: OneOrMore{"guard pause"}},
				{ArgsMatchNone: OneOrMore{"guard status"}},
			} {
				if _, err := p.matchers[0].MatchChecked(when, s); !errors.Is(err, ErrArgs) {
					t.Errorf("%s/absent=%v: error %v; want ErrArgs", dialect, absent, err)
				}
			}
			d := Evaluate(s, p)
			if d.Decision != "blocked" || d.RuleID != "builtin/guard-commands" || d.Reason != selfCommandsReason || !d.Enforced {
				t.Errorf("%s/absent=%v: %s by %s (%q)", dialect, absent, d.Decision, d.RuleID, d.Reason)
			}
		}
	}
	// A parsed program with no arguments is known; unrelated file actions stay unaffected.
	for _, s := range []Subject{selfShell("true"), selfWrite("/home/alice/notes.txt")} {
		if d := Evaluate(s, p); d.Decision != "auto" {
			t.Errorf("known input: %s by %s; want auto", d.Decision, d.RuleID)
		}
	}
}

// TestBuiltinScopeFromCompiler: the compiler embeds the protected set as the scope guard of
// the effective policy. The matcher accepts it instead of refusing a redefinition, so a
// policy bound to built-in scopes without a protected set still protects the Guard home; a
// definition of any other built-in scope is refused as before.
func TestBuiltinScopeFromCompiler(t *testing.T) {
	t.Parallel()

	sets := selfSets(t)
	sets.Scopes = map[string][]string{action.ScopeGuard: {selfGuardHome + "/**", "**/.secruna/**"}}

	m, err := NewMatcher(sets)
	if err != nil {
		t.Fatalf("NewMatcher refuses the scope guard of the compiler: %v", err)
	}

	w := When{PathAnyIn: OneOrMore{action.ScopeGuard}, PathOp: "write"}
	for path, want := range map[string]bool{
		selfGuardHome + "/policy.yaml":             true,
		"/home/alice/src/app/.secruna/policy.yaml": true,
		"/home/alice/src/app/main.go":              false,
	} {
		if got, err := m.MatchChecked(w, selfWrite(path)); err != nil || got != want {
			t.Errorf("path_any_in guard for %s = %v, %v; want %v", path, got, err, want)
		}
	}

	for _, name := range []string{action.ScopeWorkspace, action.ScopeHome, action.ScopeTemp, action.ScopeSecrets} {
		sets.Scopes = map[string][]string{name: {"/nothing/**"}}
		if m, err := NewMatcher(sets); !errors.Is(err, ErrSets) || m != nil {
			t.Errorf("scope %s redefined: NewMatcher = %v, %v; want no matcher and ErrSets", name, m, err)
		}
	}

	sets.Scopes = map[string][]string{action.ScopeGuard: {"relative/**"}}
	if m, err := NewMatcher(sets); !errors.Is(err, ErrSets) || m != nil {
		t.Errorf("an invalid guard glob: NewMatcher = %v, %v; want no matcher and ErrSets", m, err)
	}
}

// TestBuiltinScopeKept: the scope guard reaches the matchers of a policy both ways. Given by
// the caller, it is kept when the scopes of the effective policy replace the caller's; embedded
// in the effective policy, it survives Compile, Encode, Decode and Bind. In both cases a write
// to the Guard home is blocked by the final built-in rule, and without the scope it is not
// (negative control: the built-in scopes of the device hold no protected set).
func TestBuiltinScopeKept(t *testing.T) {
	t.Parallel()

	guard := []string{selfGuardHome + "/**"}
	blocked := func(d schema.Decision) bool {
		return d.Decision == string(DecisionBlocked) && d.RuleID == "builtin/guard-files-write"
	}
	inside, outside := selfWrite(selfGuardHome+"/policy.yaml"), selfWrite("/home/alice/src/app/main.go")

	t.Run("without the scope", func(t *testing.T) {
		t.Parallel()

		p, err := NewPolicy(selfEffective(t, nil), selfSets(t))
		if err != nil {
			t.Fatal(err)
		}

		if d := Evaluate(inside, p); blocked(d) {
			t.Fatalf("no protected set anywhere, yet %s by %s", d.Decision, d.RuleID)
		}
	})

	t.Run("from the caller", func(t *testing.T) {
		t.Parallel()

		sets := selfSets(t)
		sets.Scopes = map[string][]string{action.ScopeGuard: guard, "ignored": {"/srv/**"}}

		p, err := NewPolicy(selfEffective(t, nil), sets)
		if err != nil {
			t.Fatalf("NewPolicy: %v", err)
		}

		if d := Evaluate(inside, p); !blocked(d) {
			t.Errorf("write to the Guard home: %s by %s; want blocked by builtin/guard-files-write", d.Decision, d.RuleID)
		}

		if d := Evaluate(outside, p); d.Decision != string(DecisionAuto) {
			t.Errorf("write to the workspace: %s by %s; want auto", d.Decision, d.RuleID)
		}
	})

	t.Run("embedded and decoded", func(t *testing.T) {
		t.Parallel()

		e := selfEffective(t, nil)
		e.Scopes[action.ScopeGuard] = guard

		c, err := Compile(e, CompileOptions{
			Engine:  Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1},
			Digests: map[string]string{"user": Digest([]byte(selfUserDoc))}, CompiledAt: "2026-11-28T00:00:00Z",
		})
		if err != nil {
			t.Fatal(err)
		}

		text, err := c.Encode()
		if err != nil {
			t.Fatal(err)
		}

		decoded, err := Decode(text)
		if err != nil {
			t.Fatal(err)
		}

		equal(t, "scope guard of the decoded policy", decoded.Scopes[action.ScopeGuard], guard)

		if err := decoded.Bind(selfSets(t)); err != nil {
			t.Fatalf("Bind: %v", err)
		}

		if d := decoded.Evaluate(inside); !blocked(d) {
			t.Errorf("write to the Guard home: %s by %s; want blocked by builtin/guard-files-write", d.Decision, d.RuleID)
		}

		if d := decoded.Evaluate(outside); d.Decision != string(DecisionAuto) {
			t.Errorf("write to the workspace: %s by %s; want auto", d.Decision, d.RuleID)
		}
	})
}

// selfShell is a classified shell action of one segment with its argument words.
func selfShell(program string, args ...string) Subject {
	a := act("shell", "interactive", "local")
	a.Shell.Dialect, a.Shell.Command = "posix", strings.Join(append([]string{program}, args...), " ")
	a.Shell.Segments = []schema.Segment{{Program: program, Class: "local"}}

	return Subject{Action: a, Args: [][]string{args}, Written: []string{program}, Now: selfNow()}
}

// selfFaults are the ways in which the argument words of a shell action are not readable: a
// word over the cap, words the caller did not supply, words that do not line up with the
// segments, a command the parser refused and a command the client cut off.
func selfFaults() map[string]func(*Subject, *rand.Rand) {
	return map[string]func(*Subject, *rand.Rand){
		"oversized argument": func(s *Subject, r *rand.Rand) {
			word := strings.Repeat("x", maxSubjectBytes+1+r.IntN(64))
			at := r.IntN(len(s.Args[0]) + 1)
			s.Args[0] = append(s.Args[0][:at:at], append([]string{word}, s.Args[0][at:]...)...)
		},
		"unknown argument words": func(s *Subject, _ *rand.Rand) { s.Args = nil },
		"misaligned argument words": func(s *Subject, _ *rand.Rand) {
			s.Action.Shell.Segments = append(s.Action.Shell.Segments, schema.Segment{Program: "true", Class: "read"})
		},
		"unparsable command": func(s *Subject, _ *rand.Rand) {
			s.Action.Shell.ParseError, s.Action.Shell.Segments, s.Args, s.Written = "unexpected end of input", nil, nil, nil
		},
		"truncated command": func(s *Subject, _ *rand.Rand) {
			cut := true
			s.Action.Shell.Truncated = &cut
		},
	}
}

// TestArgsMatchFailsClosed is the fail-closed property of args_match (SEC-3): for every shell
// action whose argument words cannot be read, a rule that blocks on args_match decides, with
// its own reason, and a rule that allows on args_match does not hold. So the record is
// blocked by the final built-in rule whatever the words were; the same words, readable and
// harmless, are allowed (negative control).
func TestArgsMatchFailsClosed(t *testing.T) {
	t.Parallel()

	p, err := NewPolicy(selfEffective(t, nil), selfSets(t))
	if err != nil {
		t.Fatal(err)
	}

	programs := []string{"secruna", "git", "/tmp/s", "echo"}
	words := []string{"guard", "pause", "remove", "status", "--for", "5m", "push", "x"}
	r := rand.New(rand.NewPCG(549, 1)) //nolint:gosec // G404: deterministic test generator, not a secret

	for name, fault := range selfFaults() {
		for range 200 {
			args := make([]string, r.IntN(5))
			for i := range args {
				args[i] = words[r.IntN(len(words))]
			}

			s := selfShell(programs[r.IntN(len(programs))], args...)
			fault(&s, r)

			d := Evaluate(s, p)
			if d.Decision != string(DecisionBlocked) || d.RuleID != "builtin/guard-commands" || d.Reason != selfCommandsReason || !d.Enforced {
				t.Fatalf("%s, %q: %s by %s (%q); want blocked by builtin/guard-commands with its reason",
					name, cut(s.Action.Shell.Command), d.Decision, d.RuleID, d.Reason)
			}
		}
	}

	if d := Evaluate(selfShell("git", "push", "x"), p); d.Decision != string(DecisionAuto) {
		t.Errorf("readable harmless words: %s by %s; want auto", d.Decision, d.RuleID)
	}

	if d := Evaluate(selfShell("secruna", "guard", "status"), p); d.Decision != string(DecisionAuto) {
		t.Errorf("readable guard status: %s by %s; want auto", d.Decision, d.RuleID)
	}
}

// TestArgsMatchEvaluationErrorFailsClosed: a blocking args_match rule whose pattern cannot be
// evaluated (a policy that reached the evaluator without validation) blocks every shell action
// with its own reason, and an allowing rule with such a pattern allows none.
func TestArgsMatchEvaluationErrorFailsClosed(t *testing.T) {
	t.Parallel()

	broken := OneOrMore{"guard {pause"} // an alternation that never closes

	e := selfEffective(t, func(builtin *Document) { builtin.Rules[1].When.ArgsMatch = broken })
	for i, l := range e.Layers {
		if l.Layer == LayerUser {
			e.Layers[i].Doc.Rules[0].When.ArgsMatch = broken // allow-shell
		}
	}

	p, err := NewPolicy(e, selfSets(t))
	if err != nil {
		t.Fatal(err)
	}

	s := selfShell("git", "push", "x")
	if _, err := p.matchers[0].MatchChecked(When{Kind: OneOrMore{"shell"}, ArgsMatch: broken}, s); !errors.Is(err, ErrPattern) {
		t.Fatalf("MatchChecked = %v; the pattern of this test must not compile", err)
	}

	d := Evaluate(s, p)
	if d.Decision != string(DecisionBlocked) || d.RuleID != "builtin/guard-commands" || d.Reason != selfCommandsReason {
		t.Errorf("%s by %s (%q); want blocked by builtin/guard-commands with its reason", d.Decision, d.RuleID, d.Reason)
	}

	for _, m := range d.MatchedRules {
		if m.RuleID == "user/allow-shell" {
			t.Errorf("an allowing rule whose pattern cannot be evaluated matched")
		}
	}
}

func TestArgsMatchErrorWithoutAction(t *testing.T) {
	t.Parallel()
	for _, mode := range []Mode{ModeObserve, ModeEnforce} {
		t.Run(string(mode), func(t *testing.T) {
			e := selfEffective(t, nil)
			e.Mode = mode
			for i, l := range e.Layers {
				if l.Layer == LayerUser {
					e.Layers[i].Doc.Rules = []Rule{{
						ID: "invalid-args", Mode: ModeEnforce,
						When: When{Program: OneOrMore{"{unclosed"}, ArgsMatch: OneOrMore{"{unclosed"}},
						Then: Then{Decision: DecisionBlocked}, Reason: selfCommandsReason,
					}}
				}
			}
			p, err := NewPolicy(e, selfSets(t))
			if err != nil {
				t.Fatal(err)
			}
			d := Evaluate(Subject{Now: selfNow()}, p)
			if d.Decision != "blocked" || d.Enforced != (mode == ModeEnforce) || d.RuleID != "default/other" || len(d.MatchedRules) != 0 {
				t.Errorf("absent action: %s by %s, enforced %t, %d matches", d.Decision, d.RuleID, d.Enforced, len(d.MatchedRules))
			}
			d = Evaluate(selfShell("git", "status"), p)
			if d.Decision != "blocked" || !d.Enforced || d.RuleID != "user/invalid-args" || d.Reason != selfCommandsReason {
				t.Errorf("present action: %s by %s, enforced %t, reason %q", d.Decision, d.RuleID, d.Enforced, d.Reason)
			}
		})
	}
}

// cut shortens a command line for a failure message.
func cut(s string) string {
	if len(s) > 60 {
		return s[:60] + "…"
	}

	return s
}
