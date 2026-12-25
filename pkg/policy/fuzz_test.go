// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/schema"
)

// Bits of the shape argument of FuzzEvaluate: which members of the subject are absent or
// inconsistent.
const (
	fuzzNoAction   = 1 << iota // no action at all
	fuzzNoShell                // a shell action without its shell member
	fuzzNoSegments             // a shell member without segments
	fuzzWrongArgs              // argument words that do not fit the segments
	fuzzNoTime                 // the zero evaluation time
	fuzzNoMCP                  // an MCP call without its mcp member
	fuzzNoPolicy               // no compiled policy
	fuzzRefused                // a shell command that the parser refused
)

// Bits of the degrade argument of FuzzEvaluate: which members of the generated policy are
// absent, empty or degenerate. The generator alone never produces them.
const (
	degEmptyLists  = 1 << iota // every list matcher present and empty; empty relaxable_by
	degNoMembers               // a rule per document without when and then, an exception without any member
	degTime                    // a time block without windows, with an empty window and an inverted freeze
	degEmptyBlocks             // empty defaults, unattended and mcp blocks; relaxes naming the rule itself
	degPatterns                // the fuzzed words as program and MCP tool globs and argument patterns
)

// degradePolicy applies the bits of degrade to a copy of p; words supplies the fuzzed
// patterns of degPatterns.
func degradePolicy(p genPolicy, degrade uint8, words string) genPolicy {
	out := slices.Clone(p)
	empty := []string{}

	for i := range out {
		d := &out[i].doc
		d.Rules, d.Exceptions = slices.Clone(d.Rules), slices.Clone(d.Exceptions)

		for j := range d.Rules {
			r := &d.Rules[j]
			if degrade&degEmptyLists != 0 {
				r.When = When{
					Kind: empty, Client: empty, Class: empty, TagsAny: empty, Program: empty, Subcommand: empty,
					ArgsMatch: empty, ArgsMatchNone: empty, MCP: &MCPMatcher{Server: empty, Tool: empty}, Time: &TimeMatcher{Within: empty},
				}
				r.RelaxableBy = []Layer{}
			}

			if degrade&degPatterns != 0 { // at most eight: a policy is small, the subject is not
				f := strings.Fields(words)
				f = f[:min(len(f), 8)]
				r.When.Program, r.When.ArgsMatch, r.When.MCP = f, f, &MCPMatcher{Server: f, Tool: f}
			}

			if degrade&degEmptyBlocks != 0 {
				r.Relaxes = r.ID
			}
		}

		// A rule without when and then (matches everything, decides nothing) and an exception
		// without any member. The rule keeps an id and a reason: a rule without them is refused
		// by validation before Merge and yields a record that the schema refuses.
		if degrade&degNoMembers != 0 {
			d.Rules = append(d.Rules, Rule{ID: "rn", Reason: "No decision."})
			d.Exceptions = append(d.Exceptions, Exception{})
		}

		if degrade&degTime != 0 {
			d.Time = &Time{
				Windows: map[string]Window{"office": {Weekdays: []string{}, Hours: "00:00-00:00"}},
				Freezes: []Freeze{{Name: "release", From: "2026-11-24T00:00", To: "2026-11-23T00:00"}},
			}
		}

		if degrade&degEmptyBlocks != 0 {
			d.Defaults, d.Unattended, d.MCP = &Defaults{Shell: &ShellDefaults{}}, &Unattended{}, &MCP{}
		}
	}

	return out
}

// fuzzSubject builds the subject of one fuzz input: an action of the kind and session mode
// given, with a shell member whose command, program and words come from the input, an MCP
// member, and the members that shape leaves out. The fingerprint is the constant pushPrint
// for every action, whatever its content: Evaluate copies it into the record and does not
// recompute it, so its value does not take part in what is fuzzed.
func fuzzSubject(kind, mode, command, words, server string, shape uint8, g *drawer) Subject {
	s := Subject{Now: pick(g, genTimes...)}
	if shape&fuzzNoTime != 0 {
		s.Now = time.Time{}
	}

	if shape&fuzzNoAction != 0 {
		return s
	}

	a := &schema.Action{
		Kind: kind, Client: pick(g, genClients...), NativeTool: "Bash", Fingerprint: pushPrint,
		Session: schema.Session{Mode: mode}, Paths: []schema.PathRef{}, Hosts: []schema.HostRef{},
	}
	s.Action = a

	fields := strings.Fields(words)
	if kind == "shell" && shape&fuzzNoShell == 0 {
		a.Shell = &schema.ActionShell{Command: command, Class: pick(g, genClasses...), Tags: fields}
		if shape&fuzzNoSegments == 0 {
			program, sub := "", ""
			if len(fields) > 0 {
				program = fields[0]
			}

			if len(fields) > 1 {
				sub = fields[1]
			}

			a.Shell.Segments = []schema.Segment{{Program: program, Subcommand: sub, Class: a.Shell.Class}}
			s.Args, s.Written = [][]string{fields}, []string{program}
		}

		if shape&fuzzWrongArgs != 0 {
			s.Args = append(s.Args, fields, nil)
		}

		if shape&fuzzRefused != 0 {
			a.Shell.ParseError = "syntax"
		}
	}

	if kind == "mcp_call" && shape&fuzzNoMCP == 0 {
		a.MCP = &schema.ActionMCP{Server: server, Tool: command, ArgKeys: fields, Args: json.RawMessage(words)}
	}

	return s
}

// checkArgsFailClosed is the fail-closed property of args_match (SEC-3) for a fuzzed shell
// subject under a final built-in args_match rule and a user layer that allows everything.
// When the argument words are not known (no shell member, no segments, words that do not fit
// the segments, a refused command or a word over the cap of SEC-5), that rule blocks with its
// own reason and no rule that allows on args_match holds. Readable words without the word
// guard are not blocked by it.
func checkArgsFailClosed(t *testing.T, s Subject, words string, shape uint8) {
	t.Helper()

	p, err := NewPolicy(selfEffective(t, nil), selfSets(t))
	if err != nil {
		t.Fatal(err)
	}

	d := Evaluate(s, p)
	fields := strings.Fields(words)
	long := func(word string) bool { return len(word) > maxSubjectBytes }
	decided := d.Decision == string(DecisionBlocked) && d.RuleID == "builtin/guard-commands" && d.Reason == selfCommandsReason && d.Enforced
	allowed := slices.ContainsFunc(d.MatchedRules, func(m schema.MatchedRule) bool { return m.RuleID == "user/allow-status" })

	if shape&(fuzzNoShell|fuzzNoSegments|fuzzWrongArgs|fuzzRefused) != 0 || slices.ContainsFunc(fields, long) {
		if !decided || allowed {
			t.Fatalf("unknown argument words: %s by %s, allowing args_match rule matched %t; want blocked by builtin/guard-commands", d.Decision, d.RuleID, allowed)
		}
	} else if decided && !slices.ContainsFunc(fields, func(word string) bool { return strings.EqualFold(word, "guard") }) {
		t.Fatalf("readable words without the word guard are blocked by %s", d.RuleID)
	}
}

// recordViolation says what is wrong with the record d of subject s under policy p, or is empty.
// Every record names the action and the policy it was given and validates against
// decision-v1.schema.json. Without an action or a policy it is blocked, enforced unless an
// observing policy only logs it (ADR 0002 decision 3), and there is no action_fingerprint or
// policy_hash to name: Evaluate leaves exactly that member empty, which the schema refuses. Only
// that member is replaced before the validation, so that the rest of the record is still checked.
func recordViolation(d schema.Decision, s Subject, p *Policy) string {
	fingerprint, hash := "", ""
	if s.Action != nil {
		fingerprint = s.Action.Fingerprint
	}

	if p != nil {
		hash = p.Hash
	}

	if d.ActionFingerprint != fingerprint || d.PolicyHash != hash {
		return fmt.Sprintf("the record names action %q and policy %q; want %q and %q", d.ActionFingerprint, d.PolicyHash, fingerprint, hash)
	}

	if s.Action == nil || p == nil {
		enforcing := p == nil || p.Effective.Mode == ModeEnforce
		if d.Decision != string(DecisionBlocked) || d.Enforced != enforcing {
			return fmt.Sprintf("without an action or a policy the record is %s, enforced %t; want blocked, enforced %t", d.Decision, d.Enforced, enforcing)
		}
	}

	if s.Action == nil {
		d.ActionFingerprint = fixedHash
	}

	if p == nil {
		d.PolicyHash = fixedHash
	}

	doc, err := json.Marshal(d)
	if err != nil {
		return fmt.Sprintf("the record does not encode: %v", err)
	}

	if err := schema.Validate(schema.DecisionV1, doc); err != nil {
		return fmt.Sprintf("the record does not validate against decision-v1: %v\n%s", err, doc)
	}

	return ""
}

// TestRecordViolation: the check of FuzzEvaluate accepts the records of Evaluate for a subject
// with and without an action and a policy, and catches a record broken in any other member.
func TestRecordViolation(t *testing.T) {
	t.Parallel()

	policyOf := func(m Mode) *Policy {
		return compiledFor(t, Merge(genPolicy{{doc: Document{Layer: LayerOrg, File: "org.yaml", Version: 1, Mode: m}}}.sources(), MergeOptions{}))
	}
	push := Subject{Action: &schema.Action{
		Kind: "net_fetch", Client: "claude-code", Fingerprint: pushPrint, Session: schema.Session{Mode: "interactive"},
	}, Now: genTimes[0]}
	none := Subject{Now: genTimes[0]}

	broken := []struct {
		name   string
		change func(d *schema.Decision)
	}{
		{"another schema", func(d *schema.Decision) { d.Schema = "secruna.decision/v0" }},
		{"an unknown decision", func(d *schema.Decision) { d.Decision = "allowed" }},
		{"an unknown mode", func(d *schema.Decision) { d.Mode = "" }},
		{"an unknown session mode", func(d *schema.Decision) { d.SessionMode = "batch" }},
		{"no list of matched rules", func(d *schema.Decision) { d.MatchedRules = nil }},
		{"another action", func(d *schema.Decision) { d.ActionFingerprint += "0" }},
		{"another policy", func(d *schema.Decision) { d.PolicyHash += "0" }},
	}
	loosened := []struct {
		name   string
		change func(d *schema.Decision)
	}{
		{"allowed", func(d *schema.Decision) { d.Decision = string(DecisionAuto) }},
		{"enforced flipped", func(d *schema.Decision) { d.Enforced = !d.Enforced }},
	}

	for _, tc := range []struct {
		name string
		s    Subject
		p    *Policy
	}{
		{"action and policy", push, policyOf(ModeEnforce)},
		{"no action, enforcing policy", none, policyOf(ModeEnforce)},
		{"no action, observing policy", none, policyOf(ModeObserve)},
		{"no policy", push, nil},
		{"no action, no policy", none, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if msg := recordViolation(Evaluate(tc.s, tc.p), tc.s, tc.p); msg != "" {
				t.Fatalf("the record of Evaluate: %s", msg)
			}

			controls := broken
			if tc.s.Action == nil || tc.p == nil {
				controls = slices.Concat(broken, loosened)
			}

			for _, c := range controls {
				d := Evaluate(tc.s, tc.p)
				if c.change(&d); recordViolation(d, tc.s, tc.p) == "" {
					t.Errorf("%s: the check did not catch the broken record", c.name)
				}
			}
		})
	}
}

// FuzzEvaluate: Evaluate is total (ADR 0002 decision 2, PR-32, policy-language A.14): random
// and adversarial subjects (absent members, empty lists, 64 KiB commands) under a generated
// policy that degrade makes degenerate (absent members, empty lists and blocks, degenerate time
// blocks, fuzzed patterns) always yield a record. A policy that NewPolicy refuses is evaluated
// as no policy, which is what a caller holds then. recordViolation is what every record must
// satisfy, with or without an action and a policy. A shell subject is also checked against the
// fail-closed property of args_match (checkArgsFailClosed).
func FuzzEvaluate(f *testing.F) {
	long := strings.Repeat("git push origin main ", (64<<10)/21+1)[:64<<10]

	f.Add(uint16(0), "shell", "interactive", "git push origin main", "git push origin main", "github", uint8(0), uint8(0))
	f.Add(uint16(1), "shell", "unattended", long, long, "", uint8(0), uint8(degPatterns))
	f.Add(uint16(2), "shell", "", "", "", "", uint8(fuzzNoShell), uint8(degEmptyLists))
	f.Add(uint16(3), "shell", "batch", "rm -rf x", "", "", uint8(fuzzNoSegments|fuzzWrongArgs), uint8(degNoMembers))
	f.Add(uint16(4), "mcp_call", "interactive", "get_issue", `{"a":1}`, "jira", uint8(0), uint8(degTime))
	f.Add(uint16(5), "mcp_call", "unattended", "", "", "", uint8(fuzzNoMCP|fuzzNoTime), uint8(degEmptyBlocks))
	f.Add(uint16(6), "", "", "", "", "", uint8(fuzzNoAction), uint8(0))
	f.Add(uint16(7), "no_such_kind", "interactive", "", "", "", uint8(fuzzNoPolicy), uint8(0))
	f.Add(uint16(8), "net_fetch", "unattended", "", "", "", uint8(0), uint8(0xff))
	f.Add(uint16(9), "shell", "interactive", "git push", "[ *** (?", "*", uint8(0), uint8(degPatterns|degEmptyBlocks))
	f.Add(uint16(10), "shell", "interactive", "guard status", "secruna guard status", "", uint8(fuzzRefused), uint8(0))
	f.Add(uint16(11), "shell", "unattended", "echo x", "echo "+strings.Repeat("x", maxSubjectBytes+1), "", uint8(0), uint8(0))
	f.Add(uint16(12), "shell", "interactive", "git status", "git status", "", uint8(fuzzWrongArgs), uint8(0))

	f.Fuzz(func(t *testing.T, seed uint16, kind, mode, command, words, server string, shape, degrade uint8) {
		g := newGen(int(seed))
		pol, s := degradePolicy(genPolicyOf(g), degrade, words), fuzzSubject(kind, mode, command, words, server, shape, g)

		var p *Policy
		if shape&fuzzNoPolicy == 0 {
			if compiled, err := NewPolicy(Merge(pol.sources(), MergeOptions{RepoTrusted: true}), testDevice(t)); err == nil {
				p, compiled.Hash = compiled, fixedHash
			}
		}

		if s.Action != nil && kind == "shell" {
			checkArgsFailClosed(t, s, words, shape)
		}

		d := Evaluate(s, p)

		// A rule without a decision fails closed: when it decides, the record is blocked.
		if strings.HasSuffix(d.RuleID, "/rn") && d.Decision != string(DecisionBlocked) {
			t.Fatalf("a rule without a decision decides %s", d.Decision)
		}

		if msg := recordViolation(d, s, p); msg != "" {
			t.Fatal(msg)
		}
	})
}
