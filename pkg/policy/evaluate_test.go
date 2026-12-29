// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/schema/conformance"
)

const (
	decisionsDir = "testdata/decisions"
	fixedHash    = "sha256:77c1a9e0d4b3c2f1a8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5"
	pushPrint    = "sha256:3e1f9a7b5c3d1e0f2a4b6c8d0e2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b2c4d6e8f"
	enforce      = "mode: enforce\n"
	// anyFetch is a when block that matches every fetch; rules of the step tests use it.
	anyFetch = "{kind: net_fetch}"
)

// nov23 is the default evaluation time: Monday 2026-11-23, 10:00 UTC.
func nov23() time.Time { return time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC) }

// parsed is one document of a layer, given with its whole text.
func parsed(t *testing.T, l Layer, text string) Source {
	t.Helper()

	doc, err := Parse([]byte(text), Options{File: string(l) + ".yaml", Layer: l})
	if err != nil {
		t.Fatalf("Parse %s: %v", l, err)
	}

	return Source{Doc: doc}
}

// compiled compiles an effective policy for the Linux device of matcherOf: the home
// /home/alice, the workspace /home/alice/proj and the fixed policy hash.
func compiled(t *testing.T, e *Effective) *Policy {
	t.Helper()

	return compiledGuarded(t, e, nil)
}

// compiledGuarded is compiled with the guard scope given as globs.
func compiledGuarded(t *testing.T, e *Effective, guard []string) *Policy {
	t.Helper()

	ctx := action.PathContext{OS: "linux", Home: "/home/alice"}
	roots := []string{"/home/alice/proj"}

	builtin, err := action.NewScopes(ctx, roots, guard)
	if err != nil {
		t.Fatal(err)
	}

	p, err := NewPolicy(e, Sets{Builtin: builtin, Paths: ctx, WorkspaceRoots: roots})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	p.Hash = fixedHash

	return p
}

func policyOf(t *testing.T, docs ...src) *Policy {
	t.Helper()

	return compiled(t, merged(t, docs...))
}

// rule is one rule of a test document in flow form; more holds further keys of the rule.
func rule(id, when, then string, more ...string) string {
	return "  - {id: " + id + ", when: " + when + ", then: " + then + ", reason: \"Reason of " + id + ".\"" +
		strings.Join(append([]string{""}, more...), ", ") + "}\n"
}

// rules is an enforcing document with the given rules.
func rules(list ...string) string { return enforce + "rules:\n" + strings.Join(list, "") }

// workedExample is the policy of A.5.5.
func workedExample(t *testing.T) *Policy {
	t.Helper()

	return policyOf(t,
		user(rules(rule("my-pushes-are-fine", "{kind: shell, program: git, subcommand: push}", "auto"))),
		team("payments", enforce+`rules:
  - id: push-to-main-needs-lead
    when: {kind: shell, program: git, subcommand: push, args_match: [main]}
    then: {ask: {approvers: payments-leads}}
    reason: "Push to the main branch of a payments repository."
`),
		org(rules(
			rule("no-force-push", `{kind: shell, program: git, subcommand: push, args_match: ["--force*", "-f"]}`, "blocked", "final: true"),
			rule("publish-needs-confirmation", "{kind: shell, class: publish}", "ask", "relaxable_by: [team]"))))
}

// rollout is Example 10: an observing organisation policy with two enforcing rules, on an
// enrolled device, with further documents beside it.
func rollout(t *testing.T, more ...Source) *Policy {
	t.Helper()

	p := compiled(t, Merge(append(more, parsed(t, LayerOrg, string(readFile(t, examplesDir+"/10-observe-rollout.yaml")))), MergeOptions{}))
	p.BundleVersion = 12

	return p
}

// command is a shell action of one segment in the payments repository; words are the
// argument words after the program.
func command(class, program string, words ...string) Subject {
	seg := schema.Segment{Program: program[strings.LastIndex(program, "/")+1:], Class: class} // the base name
	if len(words) > 0 {
		seg.Subcommand = words[0]
	}

	a := shell(strings.Join(append([]string{program}, words...), " "), class, nil, seg)
	a.Fingerprint = pushPrint

	return Subject{Action: &a, Args: [][]string{words}, Written: []string{program}, Now: nov23()}
}

func pushMain() Subject { return command("publish", "git", "push", "origin", "main") }

// readKey reads a private key of the home directory.
func readKey() Subject {
	return Subject{Now: nov23(), Action: &action.Action{
		Kind: "file_read", Client: "claude-code", NativeTool: "Read", Session: schema.Session{Mode: "interactive"},
		Paths:       []schema.PathRef{ref("/home/alice/.ssh/id_ed25519", "read", true)},
		Fingerprint: "sha256:9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b",
	}}
}

// subject wraps an action of the merge tests with a fingerprint and the default time.
func subject(a *action.Action) Subject {
	a.Fingerprint = pushPrint

	return Subject{Action: a, Now: nov23()}
}

// in returns the subject in a session of another mode.
func in(mode string, s Subject) Subject {
	a := *s.Action
	a.Session.Mode = mode
	s.Action = &a

	return s
}

// on returns the subject at another evaluation time.
func on(t *testing.T, at string, s Subject) Subject {
	t.Helper()

	s.Now = instant(t, at)

	return s
}

// brief is the outcome of a record on one line.
func brief(d schema.Decision) string {
	out := d.Decision
	if d.Route != "" {
		out += " " + d.Route
	}

	return fmt.Sprintf("%s by %s, enforced %t, mode %s", out, d.RuleID, d.Enforced, d.Mode)
}

// statuses lists matched_rules as "<rule> <decision> <status>[ by <relaxed_by>]".
func statuses(d schema.Decision) []string {
	out := []string{}

	for _, m := range d.MatchedRules {
		line := m.RuleID + " " + m.Decision + " " + m.Status
		if m.RelaxedBy != "" {
			line += " by " + m.RelaxedBy
		}

		out = append(out, line)
	}

	return out
}

// stepCase is one row of the step tests: a policy, a subject and the expected record.
type stepCase struct {
	name     string
	docs     []src
	s        Subject
	want     string   // brief
	statuses []string // nil: not compared
}

func runSteps(t *testing.T, cases []stepCase) {
	t.Helper()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := Evaluate(tc.s, policyOf(t, tc.docs...))
			equal(t, "record", brief(d), tc.want)

			if tc.statuses != nil {
				equal(t, "matched_rules", statuses(d), tc.statuses)
			}
		})
	}
}

// TestWorkedExample: acceptance criterion 1 (A.5.5).
func TestWorkedExample(t *testing.T) {
	d := Evaluate(pushMain(), workedExample(t))

	equal(t, "record", brief(d), "ask approvers:payments-leads by team:payments/push-to-main-needs-lead, enforced true, mode enforce")
	equal(t, "reason", d.Reason, "Push to the main branch of a payments repository.")
	equal(t, "matched_rules", statuses(d), []string{
		"org/publish-needs-confirmation ask(self) shadowed",
		"team:payments/push-to-main-needs-lead ask(approvers:payments-leads) applied",
		"user/my-pushes-are-fine auto rejected_relaxation",
	})

	forced := Evaluate(command("publish", "git", "push", "--force", "origin", "main"), workedExample(t))
	equal(t, "force push", brief(forced), "blocked by org/no-force-push, enforced true, mode enforce")
}

// TestGoldenDecisions: acceptance criterion 2. The four example records of A.7 are reproduced
// member for member; the hash, the fingerprints, the bundle version and the compile note are
// fixed inputs.
func TestGoldenDecisions(t *testing.T) {
	secrets := parsed(t, LayerBuiltin, head+"rules:\n"+rule("secrets-read", "{kind: [file_read, file_write, shell], path_any_in: secrets}", "blocked", "final: true"))

	worked := workedExample(t)
	worked.BundleVersion = 12
	worked.Notes = map[string][]string{"team:payments/push-to-main-needs-lead": {"codex: no native prompt; approver route unaffected"}}

	status := command("read", "git", "status")
	status.Action.Fingerprint = "sha256:0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d"

	for _, tc := range []struct {
		name string
		p    *Policy
		s    Subject
	}{
		{"decision-ask-approvers", worked, pushMain()},
		{"decision-auto-default", policyOf(t, org(enforce)), status},
		{"decision-blocked-final-observe", rollout(t, secrets), readKey()},
		{"decision-blocked-final-observe", rollout(t, Source{Doc: binaryBuiltin(t)}), readKey()}, // the rules that the binary ships
		{"decision-observed-would-ask", rollout(t), on(t, "2026-12-01T10:00:00Z", pushMain())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := json.MarshalIndent(Evaluate(tc.s, tc.p), "", "  ")
			if err != nil {
				t.Fatal(err)
			}

			want := readFile(t, decisionsDir+"/"+tc.name+".json")
			if got = append(got, '\n'); !bytes.Equal(got, want) {
				t.Errorf("record:\n%s\nwant:\n%s", got, want)
			}

			if !bytes.Equal(want, readFile(t, examplesDir+"/"+tc.name+".json")) {
				t.Errorf("%s/%s.json is not the example record of A.7", decisionsDir, tc.name)
			}

			if err := schema.Validate("decision-v1", got); err != nil {
				t.Errorf("the record does not validate: %v", err)
			}
		})
	}
}

// TestEnforceRuleInAnObservingPolicy covers Example 10 using the enforced definition
// in A.5.3's algorithm and A.7 (PR-6, FR-3.9): rows 1 and 2 are enforced, as are auto
// decisions. This does not establish the broader literal "any other action" clause of A.5.3's prose.
func TestEnforceRuleInAnObservingPolicy(t *testing.T) {
	p := rollout(t)

	for _, tc := range []struct {
		name string
		s    Subject
		want string
	}{
		{"row 1", readKey(), "blocked by org/protect-secrets, enforced true, mode enforce"},
		{"row 2", command("outbound", "gh", "pr", "comment", "12"), "blocked by org/no-outbound, enforced true, mode enforce"},
		{"row 3", on(t, "2026-12-01T10:00:00Z", pushMain()), "ask self by org/publish-default, enforced false, mode observe"},
		{"row 4, freeze", on(t, "2026-12-23T10:00:00Z", pushMain()), "blocked by org/freeze-no-publish, enforced false, mode observe"},
		{"row 5, after hours", on(t, "2026-11-28T22:00:00Z", command("publish", "terraform", "apply")), "blocked by org/after-hours-approvals, enforced false, mode observe"},
		{"a default", command("unknown", "frobnicate"), "ask self by default/shell.unknown, enforced false, mode observe"},
		{"auto changes nothing", command("read", "git", "status"), "auto by default/shell.read, enforced true, mode observe"},
	} {
		d := Evaluate(tc.s, p)
		equal(t, tc.name, brief(d), tc.want)
		equal(t, tc.name+": would", d.Would, (*schema.Would)(nil))
	}
}

// TestTwoPasses covers the passes would and hard and EffMode (A.5.3, PR-6).
func TestTwoPasses(t *testing.T) {
	publish, read := "{kind: shell, class: publish}", "{kind: shell, class: read}"
	watch := func(when, then string) src {
		return org(rules(rule("watch", when, then, "mode: observe")))
	}

	d := Evaluate(pushMain(), policyOf(t, watch(publish, "blocked")))
	equal(t, "observed rule is stricter", brief(d), "ask self by default/shell.publish, enforced true, mode enforce")
	equal(t, "would", d.Would, &schema.Would{Decision: "blocked", RuleID: "org/watch", Reason: "Reason of watch."})
	equal(t, "matched_rules", statuses(d), []string{"org/watch blocked observe_only"})
	equal(t, "default_used", d.DefaultUsed, "shell.publish")

	// Example 10 row 8: the default still applies, and would is omitted when it is not stricter.
	d = Evaluate(pushMain(), policyOf(t, watch(publish, "ask")))
	equal(t, "observed rule is not stricter", brief(d), "ask self by default/shell.publish, enforced true, mode enforce")
	equal(t, "would", d.Would, (*schema.Would)(nil))
	equal(t, "matched_rules", statuses(d), []string{"org/watch ask(self) observe_only"})

	// The enforced decision is auto: the record says what enforce would do.
	d = Evaluate(command("read", "git", "status"), policyOf(t, watch(read, "blocked")))
	equal(t, "auto is enforced", brief(d), "blocked by org/watch, enforced false, mode observe")
	equal(t, "matched_rules", statuses(d), []string{"org/watch blocked observe_only"})

	d = Evaluate(pushMain(), policyOf(t, org("")))
	equal(t, "observing policy", brief(d), "ask self by default/shell.publish, enforced false, mode observe")

	// A rule keeps its own mode: one enforcing rule of a lower layer in an observing policy.
	d = Evaluate(pushMain(), policyOf(t, org(""), user("rules:\n"+rule("mine", publish, "blocked", "mode: enforce"))))
	equal(t, "enforcing user rule", brief(d), "blocked by user/mine, enforced true, mode enforce")
}

// TestUnattended: acceptance criterion 4 (PR-5). An ask for the person at the keyboard becomes
// blocked, in the result and in would; an ask routed to approvers stays.
func TestUnattended(t *testing.T) {
	example2 := compiled(t, Merge([]Source{parsed(t, LayerOrg, string(readFile(t, examplesDir+"/02-org-approvers.yaml")))}, MergeOptions{}))
	feature := command("publish", "git", "push", "origin", "feature/x")
	yes := true

	for _, tc := range []struct {
		name      string
		s         Subject
		want      string
		transform *bool
	}{
		{"Example 2 row 6", in("unattended", feature), "blocked by org/publish-default, enforced true, mode enforce", &yes},
		{"Example 2 row 7", in("unattended", pushMain()), "ask approvers:leads by org/push-protected-branch, enforced true, mode enforce", nil},
		{"interactive", feature, "ask self by org/publish-default, enforced true, mode enforce", nil},
		{"a default", in("unattended", command("unknown", "frobnicate")), "blocked by default/shell.unknown, enforced true, mode enforce", &yes},
		{"an unknown session mode is unattended", in("", feature), "blocked by org/publish-default, enforced true, mode enforce", &yes},
	} {
		d := Evaluate(tc.s, example2)
		equal(t, tc.name, brief(d), tc.want)
		equal(t, tc.name+": unattended_transform", d.UnattendedTransform, tc.transform)
	}

	// unattended.rules take part in unattended sessions only (step 1).
	only := policyOf(t, org(enforce+"unattended:\n  rules:\n  "+rule("un-no-fetch", anyFetch, "blocked")))
	equal(t, "interactive", brief(Evaluate(subject(fetch()), only)), "ask self by default/net_fetch, enforced true, mode enforce")
	d := Evaluate(in("unattended", subject(fetch())), only)
	equal(t, "unattended", brief(d), "blocked by org/un-no-fetch, enforced true, mode enforce")
	equal(t, "unattended_transform of a blocked rule", d.UnattendedTransform, (*bool)(nil))
}

// TestUnattendedTwoPassOrder preserves the order of A.5.3: would is selected before
// the unattended transform. It can therefore ask approvers beside a blocked result.
func TestUnattendedTwoPassOrder(t *testing.T) {
	for _, policyMode := range []string{"observe", "enforce"} {
		for _, tc := range []struct {
			name, then, decision, route, matched string
		}{
			{"self", "ask", "", "", "ask(self)"},
			{"approvers", "{ask: {approvers: leads}}", "ask", "approvers:leads", "ask(approvers:leads)"},
			{"two people", "{ask: {approvers: leads, two_person: true}}", "ask", "approvers:leads", "ask(approvers:leads,two_person)"},
			{"blocked", "blocked", "blocked", "", "blocked"},
		} {
			t.Run(policyMode+"/"+tc.name, func(t *testing.T) {
				p := policyOf(t, org("mode: "+policyMode+"\nrules:\n"+
					rule("hard", anyFetch, "ask", "mode: enforce")+
					rule("watch", anyFetch, tc.then, "mode: observe")))
				var wantWould *schema.Would
				if tc.decision != "" {
					wantWould = &schema.Would{Decision: tc.decision, Route: tc.route, RuleID: "org/watch", Reason: "Reason of watch."}
				}

				for _, session := range []string{"interactive", "unattended"} {
					d := Evaluate(in(session, subject(fetch())), p)
					want, transformed := "ask self", (*bool)(nil)
					if session == "unattended" {
						yes := true
						want, transformed = "blocked", &yes
					}

					equal(t, session+": record", brief(d), want+" by org/hard, enforced true, mode enforce")
					equal(t, session+": would", d.Would, wantWould)
					equal(t, session+": unattended_transform", d.UnattendedTransform, transformed)
					equal(t, session+": matched_rules", statuses(d), []string{
						"org/hard ask(self) applied",
						"org/watch " + tc.matched + " observe_only",
					})
					validRecord(t, d)
				}
			})
		}
	}
}

// TestRecords sweeps policies and actions in both session modes: every record validates
// against secruna.decision/v1 and names its rule, its reason and the policy (FR-3.8,
// NFR-0.11); no unattended record asks the person at the keyboard (acceptance criterion 4);
// and with every mode observe nothing but auto is enforced (FR-3.9).
func TestRecords(t *testing.T) {
	registry := org(enforce + "mcp:\n  servers:\n    github:\n      tools: {\"get_*\": auto, \"delete_*\": blocked}\n")
	policies := map[string]*Policy{
		"worked example": workedExample(t), "example 10": rollout(t), "no document": policyOf(t), "registry": policyOf(t, registry),
		"observing": policyOf(t, org("rules:\n"+rule("fetch-leads", anyFetch, "{ask: {approvers: leads, two_person: true}}")), user("")),
	}
	subjects := []Subject{
		pushMain(), command("read", "git", "status"), command("unknown", "frobnicate"), readKey(), subject(fetch()),
		subject(call("github", "delete_repo", "")), subject(call("github", "get_issue", "")), subject(call("other", "x", "")),
		subject(act("subagent", "interactive", "")), subject(act("no_such_kind", "interactive", "")),
	}

	for _, name := range slices.Sorted(maps.Keys(policies)) {
		for i, s := range subjects {
			for _, mode := range []string{"interactive", "unattended"} {
				d := Evaluate(in(mode, s), policies[name])
				where := fmt.Sprintf("%s, subject %d, %s", name, i, mode)

				doc, err := json.Marshal(d)
				if err != nil {
					t.Fatal(err)
				}

				if err := schema.Validate("decision-v1", doc); err != nil {
					t.Errorf("%s: the record does not validate: %v\n%s", where, err, doc)
				}

				if d.RuleID == "" || d.Reason == "" || d.PolicyHash != fixedHash || d.SessionMode != mode {
					t.Errorf("%s: rule_id %q, reason %q, policy_hash %q, session_mode %q", where, d.RuleID, d.Reason, d.PolicyHash, d.SessionMode)
				}

				asksSelf := d.Decision == "ask" && d.Route == "self" || d.Would != nil && d.Would.Decision == "ask" && d.Would.Route == "self"
				if mode == "unattended" && asksSelf {
					t.Errorf("%s: an unattended record asks the person at the keyboard: %s", where, doc)
				}

				if d.UnattendedTransform != nil && (mode != "unattended" || d.Decision != "blocked" || !*d.UnattendedTransform) {
					t.Errorf("%s: unattended_transform on %s", where, brief(d))
				}

				if name == "observing" && d.Enforced != (d.Decision == "auto") {
					t.Errorf("%s: an observing policy gave %s", where, brief(d))
				}

				// A.7 defines enforced as "mode = enforce, or the decision is auto".
				// This checks that definition, not the conflicting literal wording of A.5.3's prose.
				if name == "example 10" && d.Enforced != (d.Mode == "enforce" || d.Decision == "auto") {
					t.Errorf("%s: Example 10 gave %s", where, brief(d))
				}

				if name == "example 10" && d.Mode == "enforce" && !strings.HasPrefix(d.RuleID, "org/protect-secrets") &&
					!strings.HasPrefix(d.RuleID, "org/no-outbound") {
					t.Errorf("%s: Example 10 enforced a rule without mode: enforce: %s", where, brief(d))
				}
			}
		}
	}
}

// TestExceptionValidity: acceptance criterion 5 (A.5.4 item 4, FR-3.23; Example 9). An
// exception is valid from granted_at to expires inclusive, in the zone of its document;
// outside that range it is ignored and the evaluation goes on.
func TestExceptionValidity(t *testing.T) {
	const (
		base   = `{id: ex-2026-11-migration, relaxes: publish-default, when: {kind: shell, program: "./ops/migrate", args_match: ["--env staging"]}, then: auto, reason: "Staging data migration week.", expires: "2026-12-05"`
		dated  = "exceptions:\n  - " + base + `, granted_at: "2026-11-23"}` + "\n"
		auto   = "auto by repo/ex-2026-11-migration, enforced true, mode enforce"
		ask    = "ask self by org/publish-default, enforced true, mode enforce"
		zoned  = "time: {zone: Pacific/Auckland}\n"
		noDate = "exceptions:\n  - " + base + "}\n"
	)

	staging := command("publish", "./ops/migrate", "--env", "staging")
	orgDoc := org(rules(rule("publish-default", "{kind: shell, class: publish}", "ask", "relaxable_by: [team, repo]")))

	for _, tc := range []struct {
		name string
		repo string
		s    Subject
		want string
	}{
		{"inside", dated, on(t, "2026-11-30T10:00:00Z", staging), auto},
		{"expired", dated, on(t, "2026-12-06T10:00:00Z", staging), ask},
		{"last day", dated, on(t, "2026-12-05T23:59:00Z", staging), auto},
		{"first day", dated, on(t, "2026-11-23T00:00:00Z", staging), auto},
		{"before granted_at", dated, on(t, "2026-11-22T23:59:00Z", staging), ask},
		{"another action", dated, on(t, "2026-11-30T10:00:00Z", command("publish", "./ops/migrate", "--env", "prod")), ask},
		{"expired in the zone of the document", zoned + dated, on(t, "2026-12-05T12:00:00Z", staging), ask},
		{"granted in the zone of the document", zoned + dated, on(t, "2026-11-22T12:00:00Z", staging), auto},
		{"without an evaluation time", dated, Subject{Action: staging.Action, Args: staging.Args, Written: staging.Written}, ask},
		{"without granted_at", noDate, on(t, "2026-11-30T10:00:00Z", staging), ask},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := Evaluate(tc.s, policyOf(t, orgDoc, repo(enforce+tc.repo)))
			equal(t, "record", brief(d), tc.want)

			if tc.want == ask {
				equal(t, "exception_id", d.ExceptionID, "")
				equal(t, "matched_rules", statuses(d), []string{"org/publish-default ask(self) applied"})

				return
			}

			equal(t, "exception_id", d.ExceptionID, "ex-2026-11-migration")
			equal(t, "reason", d.Reason, "Staging data migration week.")
			equal(t, "matched_rules", statuses(d), []string{
				"org/publish-default ask(self) relaxed by repo/ex-2026-11-migration",
				"repo/ex-2026-11-migration auto applied",
			})
		})
	}
}

// TestDocumentWithoutZoneIsUTC: a document without time.zone is read in UTC and never in the
// zone of the device, so an exception is valid on the same days everywhere.
func TestDocumentWithoutZoneIsUTC(t *testing.T) {
	for name, p := range map[string]*Policy{
		"without a time block": policyOf(t, org(enforce)),
		"without a zone":       policyOf(t, org(enforce+"time:\n  windows:\n    office: {weekdays: [mon], hours: \"09:00-17:00\"}\n")),
	} {
		if zone := p.matchers[0].zone; zone != time.UTC {
			t.Errorf("%s: the zone is %v; want UTC", name, zone)
		}
	}
}

// TestFinalBindsLowerLayers: step 2 of A.5.3 in isolation (A.5.4 item 2).
func TestFinalBindsLowerLayers(t *testing.T) {
	final := rule("fin", anyFetch, "ask", "final: true")
	lower := user(rules(rule("stricter", anyFetch, "blocked")))

	runSteps(t, []stepCase{
		{
			"a final rule drops a stricter rule of a lower layer",
			[]src{org(rules(final)), lower},
			subject(fetch()),
			"ask self by org/fin, enforced true, mode enforce",
			[]string{"org/fin ask(self) applied", "user/stricter blocked shadowed"},
		},
		{
			"the same layer still combines by strictness",
			[]src{org(rules(final, rule("same", anyFetch, "blocked"))), lower},
			subject(fetch()),
			"blocked by org/same, enforced true, mode enforce",
			[]string{"org/fin ask(self) shadowed", "org/same blocked applied", "user/stricter blocked shadowed"},
		},
		{
			"without final the lower layer tightens",
			[]src{org(rules(rule("fin", anyFetch, "ask"))), lower},
			subject(fetch()),
			"blocked by user/stricter, enforced true, mode enforce",
			[]string{"org/fin ask(self) shadowed", "user/stricter blocked applied"},
		},
		{
			"a final builtin rule binds the layers below",
			[]src{{layer: LayerBuiltin, body: "rules:\n" + rule("b", anyFetch, "auto", "final: true")}, org(rules(rule("tight", anyFetch, "blocked")))},
			subject(fetch()),
			"auto by builtin/b, enforced true, mode enforce",
			[]string{"builtin/b auto applied", "org/tight blocked shadowed"},
		},
		{
			"a builtin rule without final does not bind the layers below",
			[]src{{layer: LayerBuiltin, body: "rules:\n" + rule("b", anyFetch, "ask")}, org(rules(rule("tight", anyFetch, "blocked")))},
			subject(fetch()),
			"blocked by org/tight, enforced true, mode enforce",
			nil,
		},
	})
}

// TestBuiltinFinalityPerRule: step 2 of A.5.3 with the built-in layer of guard-runtime
// §10.2 (project decision). The built-in layer takes final from each rule: the
// protective builtin/guard-files-write shadows every lower layer, the non-final
// builtin/secrets-in-args is tightened by a final blocked rule of the organisation.
func TestBuiltinFinalityPerRule(t *testing.T) {
	builtin := src{layer: LayerBuiltin, body: strings.TrimPrefix(builtinText, "version: 1\nname: builtin\n")}
	policy := func(docs ...src) *Policy {
		return compiledGuarded(t, merged(t, append([]src{builtin}, docs...)...), []string{"**/.secruna/**"})
	}

	curl := shell("curl -H Authorization https://api.example.com/user", "network", []string{"network"},
		schema.Segment{Program: "curl", Class: "network", Tags: []string{"network"}})
	curl.Secrets = []schema.Secret{{Pattern: "github_token", Where: "argument"}}

	toNetwork := rule("secret-to-network", "{secrets_in_args: any, kind: [shell, net_fetch, mcp_call], tags_any: [network]}", "blocked", "final: true")
	d := Evaluate(subject(&curl), policy(org(rules(toNetwork))))
	equal(t, "credential to the network", brief(d), "blocked by org/secret-to-network, enforced true, mode enforce")
	equal(t, "credential to the network: matched_rules", statuses(d),
		[]string{"builtin/secrets-in-args ask(self) shadowed", "org/secret-to-network blocked applied"})

	write := &action.Action{
		Kind: "file_write", Client: "claude-code", NativeTool: "Write", Session: schema.Session{Mode: "interactive"},
		Paths: []schema.PathRef{ref("/home/alice/proj/.secruna/policy.yaml", "write", true)},
	}
	anyWrite := "{kind: file_write}"
	d = Evaluate(subject(write), policy(
		org(rules(rule("writes-run", anyWrite, "auto", "final: true"))),
		user(rules(rule("no-writes", anyWrite, "blocked")))))
	equal(t, "guard file write", brief(d), "blocked by builtin/guard-files-write, enforced true, mode enforce")
	equal(t, "guard file write: matched_rules", statuses(d), []string{
		"builtin/guard-files-write blocked applied", "org/writes-run auto shadowed", "user/no-writes blocked shadowed",
	})

	// Only the final flag of guard-files-write drops this relaxation in step 2: without it the
	// team rule relaxes the organisation's rule in step 3 (status relaxed) and loses in step 4.
	d = Evaluate(subject(write), policy(
		org(rules(rule("writes-ask", anyWrite, "ask", "relaxable_by: [team]"))),
		team("docs", rules(rule("writes-run", anyWrite, "auto", "relaxes: writes-ask")))))
	equal(t, "guard file write over a relaxation", statuses(d), []string{
		"builtin/guard-files-write blocked applied", "org/writes-ask ask(self) shadowed", "team:docs/writes-run auto shadowed",
	})

	// The fixture's flags are those of the Final column of guard-runtime §10.2: every
	// protective rule is final, secrets-in-args and guard-introspect are not.
	for _, r := range doc(t, builtinFile, LayerBuiltin, builtinText).Rules {
		if want := !slices.Contains([]string{"secrets-in-args", "guard-introspect"}, r.ID); r.Final != want {
			t.Errorf("builtin/%s: final %t, guard-runtime.md §10.2 says %t", r.ID, r.Final, want)
		}
	}
}

// TestRelaxations: step 3 of A.5.3 in isolation (A.5.4 items 1 and 3).
func TestRelaxations(t *testing.T) {
	const publish, npm = "{kind: shell, class: publish}", "{kind: shell, class: publish, program: npm}"

	leads := "{ask: {approvers: leads}}"
	pub := org(rules(rule("pub", publish, leads, "relaxable_by: [team]")))
	byOrg := "ask approvers:leads by org/pub, enforced true, mode enforce"
	byDefault := "ask self by default/shell.publish, enforced true, mode enforce"

	runSteps(t, []stepCase{
		{
			"a permitted relaxation replaces the rule",
			[]src{pub, team("docs", rules(rule("easy", publish, "ask", "relaxes: pub")))},
			pushMain(),
			"ask self by team:docs/easy, enforced true, mode enforce",
			[]string{"org/pub ask(approvers:leads) relaxed by team:docs/easy", "team:docs/easy ask(self) applied"},
		},
		{
			"the layer is not in relaxable_by",
			[]src{pub, user(rules(rule("mine", publish, "auto", "relaxes: pub")))},
			pushMain(),
			byOrg,
			[]string{"org/pub ask(approvers:leads) applied", "user/mine auto rejected_relaxation"},
		},
		{
			"the relaxation is not less strict",
			[]src{pub, team("docs", rules(rule("same", publish, leads, "relaxes: pub")))},
			pushMain(),
			byOrg,
			[]string{"org/pub ask(approvers:leads) applied", "team:docs/same ask(approvers:leads) rejected_relaxation"},
		},
		{
			"the relaxed rule is final",
			[]src{org(rules(rule("locked", npm, "blocked", "final: true"))), team("docs", rules(rule("unlock", publish, "auto", "relaxes: locked")))},
			pushMain(),
			byDefault,
			[]string{"team:docs/unlock auto rejected_relaxation"},
		},
		{
			// Not final, but without relaxable_by: a lower layer may tighten it, never relax it.
			"the relaxed rule is a builtin rule without final",
			[]src{{layer: LayerBuiltin, body: "rules:\n" + rule("open", publish, "ask")}, org(rules(rule("unlock", publish, "auto", "relaxes: open")))},
			pushMain(),
			"ask self by builtin/open, enforced true, mode enforce",
			[]string{"builtin/open ask(self) applied", "org/unlock auto rejected_relaxation"},
		},
		{
			"the relaxed rule does not exist",
			[]src{org(enforce), team("docs", rules(rule("unlock", publish, "auto", "relaxes: no-such-rule")))},
			pushMain(),
			byDefault,
			[]string{"team:docs/unlock auto rejected_relaxation"},
		},
		{
			"the relaxed rule did not match: an ordinary rule of its layer",
			[]src{org(rules(rule("pub", npm, leads, "relaxable_by: [team]"))), team("docs", rules(rule("easy", publish, "ask", "relaxes: pub")))},
			pushMain(),
			"ask self by team:docs/easy, enforced true, mode enforce",
			[]string{"team:docs/easy ask(self) applied"},
		},
		{
			"a relaxation reaches only the rule it names",
			[]src{org(rules(rule("pub", publish, leads, "relaxable_by: [team]"), rule("other", publish, leads))), team("docs", rules(rule("easy", publish, "auto", "relaxes: pub")))},
			pushMain(),
			"ask approvers:leads by org/other, enforced true, mode enforce",
			[]string{"org/other ask(approvers:leads) applied", "org/pub ask(approvers:leads) relaxed by team:docs/easy", "team:docs/easy auto rejected_relaxation"},
		},
	})
}

// TestRelaxationsCombined: step 3 of A.5.3 with more than one relaxation or target. Lowest
// layer first: a relaxed rule relaxes nothing itself, and a rule that is relaxed twice is
// replaced by the strictest of the relaxations.
func TestRelaxationsCombined(t *testing.T) {
	const publish = "{kind: shell, class: publish}"

	pub := org(rules(rule("pub", publish, "blocked", "relaxable_by: [team, repo]")))
	leads := "{ask: {approvers: leads}}"

	runSteps(t, []stepCase{
		{
			"a chain: the relaxed relaxation no longer relaxes",
			[]src{
				pub, team("docs", rules(rule("easy", publish, leads, "relaxes: pub", "relaxable_by: [repo]"))),
				repo(rules(rule("easier", publish, "auto", "relaxes: easy"))),
			},
			pushMain(),
			"blocked by org/pub, enforced true, mode enforce",
			[]string{
				"org/pub blocked applied", "team:docs/easy ask(approvers:leads) relaxed by repo/easier",
				"repo/easier auto rejected_relaxation",
			},
		},
		{
			"two layers relax one rule",
			[]src{
				pub, team("docs", rules(rule("easy", publish, leads, "relaxes: pub"))),
				repo(rules(rule("easier", publish, "ask", "relaxes: pub"))),
			},
			pushMain(),
			"ask approvers:leads by team:docs/easy, enforced true, mode enforce",
			[]string{
				"org/pub blocked relaxed by repo/easier", "team:docs/easy ask(approvers:leads) applied",
				"repo/easier ask(self) rejected_relaxation",
			},
		},
		{
			"two overlays relax one rule",
			[]src{
				pub, team("docs", rules(rule("easy", publish, "ask", "relaxes: pub"))),
				team("web", rules(rule("easy", publish, leads, "relaxes: pub"))),
			},
			pushMain(),
			"ask approvers:leads by team:web/easy, enforced true, mode enforce",
			[]string{
				"org/pub blocked relaxed by team:web/easy", "team:docs/easy ask(self) shadowed",
				"team:web/easy ask(approvers:leads) applied",
			},
		},
		{
			"two overlays define the relaxed id: one relaxation replaces one of them",
			[]src{
				team("docs", rules(rule("pub", publish, leads, "relaxable_by: [repo]"))),
				team("web", rules(rule("pub", publish, leads, "relaxable_by: [repo]"))),
				repo(rules(rule("easy", publish, "ask", "relaxes: pub"))),
			},
			pushMain(),
			"ask approvers:leads by team:docs/pub, enforced true, mode enforce",
			[]string{
				"team:docs/pub ask(approvers:leads) applied", "team:web/pub ask(approvers:leads) relaxed by repo/easy",
				"repo/easy ask(self) rejected_relaxation",
			},
		},
	})
}

// validRecord fails when a record does not validate against secruna.decision/v1.
func validRecord(t *testing.T, d schema.Decision) {
	t.Helper()

	doc, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}

	if err := schema.Validate("decision-v1", doc); err != nil {
		t.Errorf("the record does not validate: %v", err)
	}
}

// TestRecordCaps: a record keeps the caps of secruna.decision/v1, says what it left out and
// never leaves out the deciding rule; the decision itself does not change.
func TestRecordCaps(t *testing.T) {
	many := func(n int) string {
		list := make([]string, 0, n)
		for i := range n {
			list = append(list, rule(fmt.Sprintf("r%03d", i), anyFetch, "ask"))
		}

		return enforce + "rules:\n" + strings.Join(list, "")
	}

	t.Run("matched_rules at the cap", func(t *testing.T) {
		d := Evaluate(subject(fetch()), policyOf(t, org(many(256))))
		validRecord(t, d)
		equal(t, "matched_rules", len(d.MatchedRules), 256)
		equal(t, "compile_notes", len(d.CompileNotes), 0)
	})

	t.Run("matched_rules over the cap", func(t *testing.T) {
		// The deciding rule and a rejected relaxation come last in the order of the record.
		p := policyOf(t, org(many(300)), user(rules(rule("strict", anyFetch, "blocked"), rule("loose", anyFetch, "auto"))))
		d := Evaluate(subject(fetch()), p)
		validRecord(t, d)
		equal(t, "record", brief(d), "blocked by user/strict, enforced true, mode enforce")
		equal(t, "matched_rules", len(d.MatchedRules), 256)
		equal(t, "the first and the last two", append(statuses(d)[:1:1], statuses(d)[254:]...), []string{
			"org/r000 ask(self) shadowed", "user/loose auto rejected_relaxation", "user/strict blocked applied",
		})
		equal(t, "compile_notes", d.CompileNotes, []string{"matched_rules: 46 of 302 omitted"})
	})

	t.Run("matched_rules over the cap while observing", func(t *testing.T) {
		// Every element in observe mode is observe_only, also the one that decided or that
		// would names: those two stay in the record.
		p := policyOf(t, org("mode: observe\nrules:\n"+strings.TrimPrefix(many(300), enforce+"rules:\n")+
			rule("hard", anyFetch, "{ask: {approvers: leads}}", "mode: enforce")), user("mode: observe\nrules:\n"+rule("strict", anyFetch, "blocked")))
		d := Evaluate(subject(fetch()), p)
		validRecord(t, d)
		equal(t, "record", brief(d), "ask approvers:leads by org/hard, enforced true, mode enforce")
		equal(t, "would", d.Would.RuleID, "user/strict")
		equal(t, "the last", statuses(d)[len(d.MatchedRules)-1], "user/strict blocked observe_only")

		p = policyOf(t, org("mode: observe\nrules:\n"+strings.TrimPrefix(many(300), enforce+"rules:\n")), user("mode: observe\nrules:\n"+rule("strict", anyFetch, "blocked")))
		d = Evaluate(subject(fetch()), p)
		validRecord(t, d)
		equal(t, "record", brief(d), "blocked by user/strict, enforced false, mode observe")
		equal(t, "the last", statuses(d)[len(d.MatchedRules)-1], "user/strict blocked observe_only")
	})

	t.Run("compile_notes", func(t *testing.T) {
		p := policyOf(t, org(rules(rule("fetch", anyFetch, "ask"))))
		notes := []string{strings.Repeat("é", 300)}
		for i := range 39 {
			notes = append(notes, fmt.Sprintf("note %d", i))
		}

		p.Notes = map[string][]string{"org/fetch": notes}
		d := Evaluate(subject(fetch()), p)
		validRecord(t, d)
		equal(t, "compile_notes", len(d.CompileNotes), 32)
		equal(t, "a long note", d.CompileNotes[0], strings.Repeat("é", 255)+"…")
		equal(t, "the last note", d.CompileNotes[31], "compile_notes: 9 of 40 omitted")
		equal(t, "the notes of the policy", p.Notes["org/fetch"], notes)
	})

	t.Run("reason", func(t *testing.T) {
		for _, tc := range []struct{ name, reason, want string }{
			{"at the cap", strings.Repeat("é", 200), strings.Repeat("é", 200)},
			{"over the cap", strings.Repeat("é", 201), strings.Repeat("é", 199) + "…"},
			{"empty", "", "The deciding rule gives no reason."},
		} {
			e := merged(t, org("mode: observe\nrules:\n"+rule("hard", anyFetch, "ask", "mode: enforce")+rule("soft", anyFetch, "blocked")))
			for i := range e.Layers[0].Doc.Rules { // Parse refuses these; a decoded policy is not checked for them
				e.Layers[0].Doc.Rules[i].Reason = tc.reason
			}

			d := Evaluate(subject(fetch()), compiled(t, e))
			validRecord(t, d)
			equal(t, tc.name, []string{d.Reason, d.Would.Reason}, []string{tc.want, tc.want})
		}
	})

	t.Run("a long group name", func(t *testing.T) {
		group := strings.Repeat("g", 64)
		d := Evaluate(subject(fetch()), policyOf(t, org(rules(rule("fetch", anyFetch, "{ask: {approvers: "+group+", two_person: true}}")))))
		validRecord(t, d)
		equal(t, "route", d.Route, "approvers:"+group)
		equal(t, "matched_rules", d.MatchedRules[0].Decision, "ask(approvers:"+strings.Repeat("g", 37)+"…,two_person)")
	})
}

// TestRecordIsDetached: changing a record changes neither the policy nor a later record.
func TestRecordIsDetached(t *testing.T) {
	p := rollout(t)
	p.Notes = map[string][]string{"default/net_fetch": {"note"}}
	want := Evaluate(subject(fetch()), p)

	d := Evaluate(subject(fetch()), p)
	*d.BundleVersion = 99

	for i := range d.CompileNotes {
		d.CompileNotes[i] = "changed"
	}

	equal(t, "bundle version of the policy", p.BundleVersion, 12)
	equal(t, "a later record", Evaluate(subject(fetch()), p), want)
}

// TestStrictestAndTieBreak: step 4 of A.5.3 in isolation: the strictness order of A.3.1 and
// the tie-break (higher layer, more matcher conditions, smaller qualified id).
func TestStrictestAndTieBreak(t *testing.T) {
	one, two := "{ask: {approvers: one}}", "{ask: {approvers: two, two_person: true}}"
	order := []string{rule("a", anyFetch, "ask"), rule("b", anyFetch, one), rule("c", anyFetch, two)}

	runSteps(t, []stepCase{
		{
			"two_person is above approvers is above self",
			[]src{org(rules(order...))},
			subject(fetch()),
			"ask approvers:two by org/c, enforced true, mode enforce",
			[]string{"org/a ask(self) shadowed", "org/b ask(approvers:one) shadowed", "org/c ask(approvers:two,two_person) applied"},
		},
		{
			"blocked is above every ask, whatever the order in the file",
			[]src{org(rules(append([]string{rule("d", anyFetch, "blocked")}, order...)...))},
			subject(fetch()),
			"blocked by org/d, enforced true, mode enforce", nil,
		},
		{
			"tie: the higher layer",
			[]src{org(rules(rule("x", anyFetch, one))), user(rules(rule("a", anyFetch, "{ask: {approvers: other}}")))},
			subject(fetch()),
			"ask approvers:one by org/x, enforced true, mode enforce",
			[]string{"org/x ask(approvers:one) applied", "user/a ask(approvers:other) shadowed"},
		},
		{
			// team ranks above repo, while the qualified id "repo/a" sorts before "team:x/z":
			// only the layer comparison picks the team rule.
			"tie: team above repo whatever the ids",
			[]src{repo(rules(rule("a", anyFetch, "{ask: {approvers: other}}"))), team("x", rules(rule("z", anyFetch, one)))},
			subject(fetch()),
			"ask approvers:one by team:x/z, enforced true, mode enforce",
			[]string{"team:x/z ask(approvers:one) applied", "repo/a ask(approvers:other) shadowed"},
		},
		{
			"tie: more matcher conditions",
			[]src{org(rules(rule("a-broad", anyFetch, "blocked"), rule("z-narrow", "{kind: net_fetch, session: {mode: interactive}}", "blocked")))},
			subject(fetch()),
			"blocked by org/z-narrow, enforced true, mode enforce", nil,
		},
		{
			"tie: the smaller id",
			[]src{org(rules(rule("b", anyFetch, "blocked"), rule("a", anyFetch, "blocked")))},
			subject(fetch()),
			"blocked by org/a, enforced true, mode enforce",
			[]string{"org/a blocked applied", "org/b blocked shadowed"},
		},
	})
}

// TestBefore: the order of Strictest (A.5.3) on single pairs, so that each key of the
// tie-break decides on its own: strictness, then the higher layer, then more matcher
// conditions, then the lexically smaller qualified id. The ids are chosen so that the id
// alone would give the opposite answer wherever an earlier key decides.
func TestBefore(t *testing.T) {
	ask, blocked := Then{Decision: DecisionAsk}, Then{Decision: DecisionBlocked}

	for _, tc := range []struct {
		name          string
		first, second element
	}{
		{"strictness", element{id: "user/z", layer: LayerUser, then: blocked}, element{id: "builtin/a", layer: LayerBuiltin, then: ask, leaves: 9}},
		{"the higher layer", element{id: "team:x/z", layer: LayerTeam, then: ask}, element{id: "repo/a", layer: LayerRepo, then: ask}},
		{"more matcher conditions", element{id: "org/z", layer: LayerOrg, then: ask, leaves: 2}, element{id: "org/a", layer: LayerOrg, then: ask, leaves: 1}},
		{"the smaller id", element{id: "org/a", layer: LayerOrg, then: ask}, element{id: "org/b", layer: LayerOrg, then: ask}},
	} {
		if !before(&tc.first, &tc.second) || before(&tc.second, &tc.first) {
			t.Errorf("%s: %s is not before %s", tc.name, tc.first.id, tc.second.id)
		}
	}
}

// TestEffModeFailsClosed: EffMode (A.5.3) never turns a missing or unknown mode into observe;
// an explicit observe is the only way to observe (SEC-3). Merge leaves every layer mode
// observe or enforce, so the cases set the modes on the compiled policy directly.
func TestEffModeFailsClosed(t *testing.T) {
	noFetch := rule("no-fetch", anyFetch, "blocked")

	p := policyOf(t, org(rules(noFetch)))
	p.Effective.Layers[0].Mode = ""
	equal(t, "a layer without a mode", brief(Evaluate(subject(fetch()), p)), "blocked by org/no-fetch, enforced true, mode enforce")

	p = policyOf(t, org("rules:\n"+noFetch))
	p.Effective.Layers[0].Doc.Rules[0].Mode = "Enforce"
	equal(t, "an unknown rule mode", brief(Evaluate(subject(fetch()), p)), "blocked by org/no-fetch, enforced true, mode enforce")

	p = policyOf(t, org("rules:\n"+noFetch))
	p.Effective.Layers[0].Mode = "audit"
	equal(t, "an unknown layer mode", brief(Evaluate(subject(fetch()), p)), "blocked by org/no-fetch, enforced true, mode enforce")

	p = policyOf(t)
	p.Effective.Mode = ""
	equal(t, "a policy without a mode", brief(Evaluate(subject(fetch()), p)), "ask self by default/net_fetch, enforced true, mode enforce")

	p = policyOf(t, org("rules:\n"+noFetch))
	equal(t, "an explicit observe still observes", brief(Evaluate(subject(fetch()), p)), "blocked by org/no-fetch, enforced false, mode observe")
}

// TestLowerDocumentWithoutMode: the mode of a document is observe unless it says enforce
// (A.2.1, mode), also below an enforcing organisation policy. Its rules do not decide, but
// they are never silent: the record lists them as observe_only and carries would when they are
// stricter. A rule of the enforcing document needs no mode of its own.
func TestLowerDocumentWithoutMode(t *testing.T) {
	above := org(rules(rule("fetch-asks", anyFetch, "ask")))
	noFetch := rule("no-fetch", anyFetch, "blocked")
	would := &schema.Would{Decision: "blocked", RuleID: "user/no-fetch", Reason: "Reason of no-fetch."}

	for _, tc := range []struct {
		name, text, want, status string
		would                    *schema.Would
	}{
		{"no mode", "rules:\n" + noFetch, "ask self by org/fetch-asks", "observe_only", would},
		{"an explicit observe", "mode: observe\nrules:\n" + noFetch, "ask self by org/fetch-asks", "observe_only", would},
		{"an explicit enforce", enforce + "rules:\n" + noFetch, "blocked by user/no-fetch", "applied", nil},
		{"no mode, an enforcing rule", "rules:\n" + rule("no-fetch", anyFetch, "blocked", "mode: enforce"), "blocked by user/no-fetch", "applied", nil},
	} {
		d := Evaluate(subject(fetch()), policyOf(t, above, user(tc.text)))
		equal(t, tc.name, brief(d), tc.want+", enforced true, mode enforce")
		equal(t, tc.name+": status", statuses(d)[1], "user/no-fetch blocked "+tc.status)
		equal(t, tc.name+": would", d.Would, tc.would)
	}
}

// TestTimeInTheZoneOfItsDocument: a freeze or a window is read in the zone of the document
// that defines it, also when a rule of another document refers to it (A.2.1 time, A.3.2).
// The organisation document is in Pacific/Auckland (UTC+13 in this season); the user rules
// are in a document without a zone (UTC).
func TestTimeInTheZoneOfItsDocument(t *testing.T) {
	orgDoc := org(enforce + `time:
  zone: Pacific/Auckland
  freezes:
    - {name: release, from: "2026-12-24T00:00", to: "2026-12-27T00:00"}
  windows:
    office: {weekdays: [mon, tue, wed, thu, fri], hours: "09:00-17:00"}
`)
	userDoc := user(rules(
		rule("frozen", "{kind: net_fetch, time: {in_freeze: release}}", "blocked"),
		rule("after-hours", "{kind: net_fetch, time: {outside: office}}", "{ask: {approvers: leads}}")))
	p := policyOf(t, orgDoc, userDoc)

	for _, tc := range []struct {
		at, want string
	}{
		{"2026-12-23T12:00:00Z", "blocked by user/frozen"},                  // Thu 24 Dec 01:00 in Auckland: frozen
		{"2026-12-26T12:00:00Z", "ask approvers:leads by user/after-hours"}, // Sun 27 Dec 01:00: thawed, after hours
		{"2026-11-23T21:00:00Z", "ask self by default/net_fetch"},           // Tue 24 Nov 10:00: office hours
		{"2026-11-23T10:00:00Z", "ask approvers:leads by user/after-hours"}, // Mon 23 Nov 23:00: after hours
	} {
		d := Evaluate(on(t, tc.at, subject(fetch())), p)
		equal(t, tc.at, brief(d), tc.want+", enforced true, mode enforce")
	}
}

// TestFloor: step 5 of A.5.3 in isolation (A.5.4 item 5; the two further cases of A.5.5).
func TestFloor(t *testing.T) {
	loose := user(rules(rule("fetch-ok", anyFetch, "auto")))

	runSteps(t, []stepCase{
		{
			"a lower layer cannot go below the default of the layers above",
			[]src{org(enforce), loose},
			subject(fetch()),
			"ask self by default/net_fetch, enforced true, mode enforce",
			[]string{"user/fetch-ok auto rejected_relaxation"},
		},
		{
			"the top layer has no floor",
			[]src{loose},
			subject(fetch()),
			"auto by user/fetch-ok, enforced true, mode enforce",
			[]string{"user/fetch-ok auto applied"},
		},
		{
			"the floor is a default that a higher layer set",
			[]src{org(enforce + "defaults:\n  net_fetch: blocked\n"), team("docs", rules(rule("fetch-asks", anyFetch, "ask")))},
			subject(fetch()),
			"blocked by default/net_fetch, enforced true, mode enforce",
			[]string{"team:docs/fetch-asks ask(self) rejected_relaxation"},
		},
		{
			"a stricter rule of a lower layer stands",
			[]src{org(enforce), team("docs", rules(rule("no-fetch", anyFetch, "blocked")))},
			subject(fetch()),
			"blocked by team:docs/no-fetch, enforced true, mode enforce",
			[]string{"team:docs/no-fetch blocked applied"},
		},
		{
			"a permitted relaxation goes below the default",
			[]src{org(rules(rule("no-fetch", anyFetch, "blocked", "relaxable_by: [user]"))), user(rules(rule("fetch-ok", anyFetch, "auto", "relaxes: no-fetch")))},
			subject(fetch()),
			"auto by user/fetch-ok, enforced true, mode enforce",
			[]string{"org/no-fetch blocked relaxed by user/fetch-ok", "user/fetch-ok auto applied"},
		},
		{
			// The relaxed rule is about another kind: nothing was relaxed, so the floor stands.
			"a relaxation of a rule that did not match keeps the floor",
			[]src{org(rules(rule("no-agents", "{kind: subagent}", "blocked", "relaxable_by: [user]"))), user(rules(rule("fetch-ok", anyFetch, "auto", "relaxes: no-agents")))},
			subject(fetch()),
			"ask self by default/net_fetch, enforced true, mode enforce",
			[]string{"user/fetch-ok auto rejected_relaxation"},
		},
	})

	d := Evaluate(subject(fetch()), policyOf(t, org(enforce), loose))
	equal(t, "default_used", d.DefaultUsed, "net_fetch")
}

// TestRegistryRule: step 1 of A.5.3, the implicit registry rule (A.4.4, PR-16, PR-17): a
// blocked entry is a final rule of its layer, any other entry is a default.
func TestRegistryRule(t *testing.T) {
	const pin = "sl1:de4cghcb09mbxbdtw94n8dgr1g"

	reg := "mcp:\n  unlisted: blocked\n  servers:\n    github:\n      identity: \"" + pin + "\"\n      tools: {\"get_*\": auto, \"delete_*\": blocked}\n"
	open := user(rules(rule("open-mcp", "{kind: mcp_call}", "auto")))

	runSteps(t, []stepCase{
		{
			"a blocked entry cannot be loosened",
			[]src{org(enforce + reg), open},
			subject(call("github", "delete_repo", pin)),
			"blocked by org/registry.github.delete_*, enforced true, mode enforce",
			[]string{"org/registry.github.delete_* blocked applied", "user/open-mcp auto shadowed"},
		},
		{
			"an entry that is not blocked is a default",
			[]src{org(enforce + reg)},
			subject(call("github", "get_issue", pin)),
			"auto by default/mcp.github.get_*, enforced true, mode enforce",
			[]string{},
		},
		{
			"a matching rule takes precedence over the entry",
			[]src{org(enforce + reg + "rules:\n" + rule("gh-asks", "{kind: mcp_call, mcp: {server: github}}", "ask"))},
			subject(call("github", "get_issue", pin)),
			"ask self by org/gh-asks, enforced true, mode enforce",
			[]string{"org/gh-asks ask(self) applied"},
		},
	})

	d := Evaluate(subject(call("github", "get_issue", "sl1:another")), policyOf(t, org(enforce+reg), open))
	equal(t, "identity mismatch", brief(d), "blocked by default/mcp.unlisted, enforced true, mode enforce")
	equal(t, "compile_notes", d.CompileNotes, []string{"identity_mismatch"})
	equal(t, "default_used", d.DefaultUsed, "mcp.unlisted")
	equal(t, "reason", d.Reason, "This MCP server is not in the policy.")
}

// TestAskOptions: the record carries the resolved options of an approver route (A.3.1, A.7).
func TestAskOptions(t *testing.T) {
	then := "{ask: {approvers: leads, timeout: 20m, hold: 30s, on_unreachable: ask_self, context: full, include_diff: true, grant_validity: 120s}}"
	d := Evaluate(subject(fetch()), policyOf(t, org(rules(rule("fetch-leads", anyFetch, then)))))
	valid := 120

	equal(t, "ask", d.Ask, &schema.AskOptions{TimeoutS: 1200, HoldS: 30, OnUnreachable: "ask_self", Context: "full", IncludeDiff: true, GrantValidS: &valid})

	d = Evaluate(subject(fetch()), policyOf(t, org(rules(rule("fetch-asks", anyFetch, "ask")))))
	equal(t, "ask of the route self", d.Ask, (*schema.AskOptions)(nil))

	yes := true
	d = Evaluate(subject(fetch()), policyOf(t, org(rules(rule("fetch-ok", anyFetch, "{auto: {skip_native_prompt: true}}")))))
	equal(t, "skip_native_prompt", d.SkipNativePrompt, &yes)
}

// TestUnattendedApproverFallback: ask_self applies only interactively (A.3.1).
func TestUnattendedApproverFallback(t *testing.T) {
	for _, mode := range []string{"observe", "enforce"} {
		p := policyOf(t, org("mode: "+mode+"\nrules:\n"+
			rule("fetch-leads", anyFetch, "{ask: {approvers: leads, on_unreachable: ask_self}}")))
		for _, session := range []string{"unattended", "", "unknown", "interactive"} {
			t.Run(mode+"/"+session, func(t *testing.T) {
				d := Evaluate(in(session, subject(fetch())), p)
				want := "deny"
				if session == "interactive" {
					want = "ask_self"
				}

				if d.Ask == nil {
					t.Fatal("missing approver options")
				}

				equal(t, "fallback", d.Ask.OnUnreachable, want)
				equal(t, "route", d.Route, "approvers:leads")
				equal(t, "decision", d.Decision, "ask")
				equal(t, "enforced", d.Enforced, mode == "enforce")
				// This flag names the ask(self) -> blocked transform only (A.7).
				equal(t, "unattended_transform", d.UnattendedTransform, (*bool)(nil))
			})
		}
	}
}

// TestMissingActionFailsClosed: absent action data matches no rule, not even a broad
// auto rule, and yields the blocked default (SEC-3); an observing policy keeps its mode
// and does not enforce it (FR-3.9). A missing fingerprint stays empty: a made-up one could
// bind a grant, and the hook refuses an ask without one.
func TestMissingActionFailsClosed(t *testing.T) {
	for _, mode := range []string{"observe", "enforce"} {
		p := policyOf(t, org("mode: "+mode+"\nrules:\n"+
			rule("broad-auto", "{session: {mode: interactive}}", "auto")))
		for _, tc := range []struct {
			name string
			a    *action.Action
		}{
			{"nil", nil},
			{"empty", &action.Action{}},
			{"missing kind", &action.Action{Fingerprint: pushPrint, Session: schema.Session{Mode: "interactive"}}},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				d := Evaluate(Subject{Action: tc.a, Now: nov23()}, p)
				equal(t, "record", brief(d), fmt.Sprintf("blocked by default/other, enforced %t, mode %s", mode == "enforce", mode))
				equal(t, "policy_hash", d.PolicyHash, fixedHash)
				equal(t, "matched_rules", len(d.MatchedRules), 0)
				if tc.a == nil || tc.a.Fingerprint == "" {
					equal(t, "action_fingerprint", d.ActionFingerprint, "")
				}
				if tc.a != nil && tc.a.Fingerprint != "" {
					data, err := json.Marshal(d)
					if err != nil {
						t.Fatal(err)
					}
					if err := schema.Validate("decision-v1", data); err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}
}

// TestOrderIndependence: neither the order of the rules in a document nor the order of the
// documents changes the record (ADR 0002).
func TestOrderIndependence(t *testing.T) {
	a, b, c := rule("a", anyFetch, "ask"), rule("b", anyFetch, "{ask: {approvers: leads}}"), rule("c", "{kind: [net_fetch, shell]}", "auto")
	low := user(rules(rule("low", anyFetch, "blocked")))

	want := Evaluate(subject(fetch()), policyOf(t, org(rules(a, b, c)), low))
	equal(t, "record", brief(want), "blocked by user/low, enforced true, mode enforce")
	equal(t, "reordered", Evaluate(subject(fetch()), policyOf(t, low, org(rules(c, b, a)))), want)
}

// TestEvaluateIsTotal: every input yields a record, and an input that cannot be evaluated is
// never auto (ADR 0002 decision 2, SEC-3).
func TestEvaluateIsTotal(t *testing.T) {
	p := workedExample(t)
	bare := &action.Action{Kind: "shell", Session: schema.Session{Mode: "interactive"}}

	for _, tc := range []struct {
		name string
		s    Subject
		p    *Policy
		want string
	}{
		{"no policy", pushMain(), nil, "blocked by default/other, enforced true, mode enforce"},
		{"a policy without content", pushMain(), &Policy{}, "blocked by default/other, enforced true, mode enforce"},
		{"no action", Subject{}, p, "blocked by default/other, enforced true, mode enforce"},
		{"an empty action", Subject{Action: &action.Action{}}, p, "blocked by default/other, enforced true, mode enforce"},
		{"a shell action without its shell member", Subject{Action: bare}, p, "ask self by default/shell.unknown, enforced true, mode enforce"},
	} {
		d := Evaluate(tc.s, tc.p)
		equal(t, tc.name, brief(d), tc.want)

		if d.Schema != "secruna.decision/v1" || d.Reason == "" || d.MatchedRules == nil {
			t.Errorf("%s: schema %q, reason %q, matched_rules %v", tc.name, d.Schema, d.Reason, d.MatchedRules)
		}
	}
}

// TestRecordInventsNoDigest: a policy without a hash and an action without a fingerprint leave
// the member of the record empty. Such a record does not validate, so it cannot pass for one
// that names its policy and its action.
func TestRecordInventsNoDigest(t *testing.T) {
	unhashed := workedExample(t)
	unhashed.Hash = ""

	unprinted := pushMain()
	unprinted.Action.Fingerprint = ""

	for _, tc := range []struct {
		name        string
		s           Subject
		p           *Policy
		hash, print string
	}{
		{"no policy", pushMain(), nil, "", pushPrint},
		{"a policy without a hash", pushMain(), unhashed, "", pushPrint},
		{"no action", Subject{}, workedExample(t), fixedHash, ""},
		{"an action without a fingerprint", unprinted, workedExample(t), fixedHash, ""},
	} {
		d := Evaluate(tc.s, tc.p)
		equal(t, tc.name, []string{d.PolicyHash, d.ActionFingerprint}, []string{tc.hash, tc.print})

		doc, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}

		if schema.Validate("decision-v1", doc) == nil {
			t.Errorf("%s: a record with an empty digest validates", tc.name)
		}
	}
}

// defaultVector is one line of defaults.jsonl: an action that no rule names, or the rules that
// leave an option out, and the decision in each session mode.
type defaultVector struct {
	ID, Origin, Why string
	Default         string // the default key, or the option that the rules leave out
	Rules           string
	Action          action.Action
	Interactive     string
	Unattended      string
	OnUnreachable   string `json:"on_unreachable"`
}

// TestDefaultVectors: one vector per default (SEC-3), in both session modes. Every key of the
// product defaults has a vector.
func TestDefaultVectors(t *testing.T) {
	f, err := conformance.Load(os.DirFS(conformanceDir), "defaults.jsonl", conformance.Placeholders{Workspace: "/home/alice/proj"})
	if err != nil {
		t.Fatal(err)
	}

	covered := map[string]bool{}

	for _, line := range f.Vectors {
		var v defaultVector

		dec := json.NewDecoder(bytes.NewReader(line.Raw))
		dec.DisallowUnknownFields()

		if err := dec.Decode(&v); err != nil {
			t.Fatalf("line %d: %v", line.Line, err)
		}

		covered[v.Default] = true
		p := policyOf(t, org(enforce+v.Rules))

		for mode, want := range map[string]string{"interactive": v.Interactive, "unattended": v.Unattended} {
			d := Evaluate(in(mode, subject(&v.Action)), p)
			equal(t, v.ID+" "+mode, d.Decision, want)
			equal(t, v.ID+" "+mode+": enforced", d.Enforced, true)

			if v.OnUnreachable == "" {
				equal(t, v.ID+" "+mode+": default_used", d.DefaultUsed, v.Default)

				continue
			}

			if d.Ask == nil {
				t.Fatalf("%s %s: no approver options", v.ID, mode)
			}

			equal(t, v.ID+" "+mode+": on_unreachable", d.Ask.OnUnreachable, v.OnUnreachable)
		}
	}

	for _, key := range append(slices.Sorted(maps.Keys(productDefaults())), "on_unreachable") {
		if !covered[key] {
			t.Errorf("no vector for the default %s", key)
		}
	}
}

// TestDefaultReasons: every default key has its fixed sentence (A.7, reason). The sentences
// are shown to users and agents, so the test holds each one word for word.
func TestDefaultReasons(t *testing.T) {
	const other = "No rule of the policy names this kind of action."

	want := map[string]string{
		"shell.read":              "Reads local state only.",
		"shell.local":             "Changes local state only.",
		"shell.publish":           "This command changes shared or remote state.",
		"shell.outbound":          "This command sends a message or data to a destination outside this machine.",
		"shell.unknown":           "This command could not be classified.",
		"file_read.in_workspace":  "Reads a file inside the workspace.",
		"file_read.elsewhere":     "Reads a file outside the workspace.",
		"file_write.in_workspace": "Writes a file inside the workspace.",
		"file_write.elsewhere":    "Writes a file outside the workspace.",
		"net_fetch":               "Fetches content from the network.",
		"subagent":                "Starts a subagent.",
		"other":                   other,
		"mcp.unlisted":            "This MCP server is not in the policy.",
	}

	equal(t, "keys", slices.Sorted(maps.Keys(want)), slices.Sorted(maps.Keys(productDefaults())))

	want["mcp.github.get_*"] = "The MCP registry of the policy decides this tool."
	want["no.such.key"] = other

	for _, key := range slices.Sorted(maps.Keys(want)) {
		reason := defaultReason(key)
		equal(t, key, reason, want[key])

		if len(reason) > maxRecordReason || !strings.HasSuffix(reason, ".") {
			t.Errorf("defaultReason(%q) = %q; want one sentence of at most %d characters", key, reason, maxRecordReason)
		}
	}
}
