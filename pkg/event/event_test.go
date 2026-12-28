// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package event

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/chain"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	testID      = "evt_01m81tp1hqe00r000002f3eydh"
	testChainID = "019a8f3e-5c2b-7d41-9a6e-3f0b7c2d1e45"
	testRef     = "d_7K2M4Q"
)

func testHash(c string) string { return "sha256:" + strings.Repeat(c, 64) }

func testTime() time.Time { return time.Date(2026, 11, 22, 14, 31, 9, 623e6, time.UTC) }

func testEnv(log, maxUpload Level) Envelope {
	return Envelope{
		ID: testID, TS: testTime(), Version: "0.1.0", ChainID: testChainID, OS: "darwin",
		LogDetail: log, MaxUploadDetail: maxUpload,
	}
}

// testCall carries a value for every member of the §8.4 table, so that a member-set test sees
// each of them (a real call has a shell part or an MCP part, not both).
func testCall() Call {
	return Call{
		Client: "claude-code", ClientVersion: "2.1.327", NativeEvent: "PreToolUse", NativeTool: "Bash",
		ToolUseID: "toolu_01A1", Kind: "shell", SessionID: "s-1", SessionMode: "interactive",
		SessionModeSource: "default", ClientPermissionMode: "default",
		Shell: &schema.EventShell{
			Class: "publish", Tags: []string{"network"}, Program: "git", Subcommand: "push",
			Programs: []string{"git"}, Dialect: "posix",
		},
		MCP:        &schema.EventMCP{Server: "linear", Tool: "create_issue", ArgKeys: []string{"team", "title"}},
		Secrets:    []schema.Secret{{Pattern: "slack_token", Where: "command", Fingerprint: testHash("f")}},
		RepoRemote: "github.com/acme/app", RepoRoot: ".", RepoBranch: "main", CWD: ".",
		Summary: "git push origin main " + strings.Repeat("x", 600), Paths: []string{"src/app.ts"},
		PathsUnresolved: 2, Hosts: []string{"github.com"},
		Args: `{"command":"git push origin main"}`,
	}
}

func testDecision() schema.Decision {
	return schema.Decision{
		Schema: "secruna.decision/v1", Decision: "blocked", Enforced: true, Mode: "enforce",
		RuleID: "org/no-push", Reason: "Agents do not publish.", PolicyHash: testHash("a"),
		MatchedRules: []schema.MatchedRule{{RuleID: "org/no-push", Layer: "org", Decision: "blocked", Status: "applied"}},
		SessionMode:  "interactive", ActionFingerprint: testHash("b"),
	}
}

func testResolved() Resolved { return Resolved{Resolution: "none", DurationMS: 9} }

// builders has one constructor call per event type of guard-runtime §8.3.
func builders() map[Type]func(Envelope) (Record, error) {
	ms := int64(41)
	grant := Grant{DecisionRef: testRef, ActionFingerprint: testHash("b"), RuleID: "default/mcp.unlisted", Client: "codex"}
	exc := Exception{ID: "exc-1", Expires: "2026-12-01", RuleID: "org/no-push"}

	return map[Type]func(Envelope) (Record, error){
		TypeDecision: func(e Envelope) (Record, error) {
			return NewDecision(e, testCall(), testDecision(), testResolved())
		},
		TypeOutcome: func(e Envelope) (Record, error) {
			return NewOutcome(e, testCall(), Outcome{Outcome: "success", ToolDurationMS: &ms, ActionFingerprint: testHash("b")})
		},
		TypeApplied: func(e Envelope) (Record, error) {
			return NewApplied(e, Applied{
				Clients: []string{"claude-code"}, Scope: "user", ManifestSHA256: testHash("c"), FilesChanged: 4,
				PolicyHash: testHash("a"),
			})
		},
		TypeRemoved: func(e Envelope) (Record, error) {
			return NewRemoved(e, Removed{Clients: []string{"cursor"}, Scope: "user", ByteIdentical: true})
		},
		TypePaused: func(e Envelope) (Record, error) {
			return NewPaused(e, testTime().Add(time.Hour), "debugging a hook")
		},
		TypeResumed:          func(e Envelope) (Record, error) { return NewResumed(e, "expiry") },
		TypeTrusted:          func(e Envelope) (Record, error) { return NewTrusted(e, "~/src/app", testHash("d")) },
		TypeUntrusted:        func(e Envelope) (Record, error) { return NewUntrusted(e, "~/src/app", testHash("d")) },
		TypeGrantCreated:     func(e Envelope) (Record, error) { return NewGrantCreated(e, grant) },
		TypeGrantConsumed:    func(e Envelope) (Record, error) { return NewGrantConsumed(e, grant) },
		TypeGrantExpired:     func(e Envelope) (Record, error) { return NewGrantExpired(e, grant) },
		TypeExceptionAdded:   func(e Envelope) (Record, error) { return NewExceptionAdded(e, exc) },
		TypeExceptionRemoved: func(e Envelope) (Record, error) { return NewExceptionRemoved(e, exc) },
		TypeInputMismatch: func(e Envelope) (Record, error) {
			return NewInputMismatch(e, "claude-code", "Bash", schema.InputMismatch{DecisionEventID: e.ID, EvaluatedFingerprint: testHash("a"), ExecutedFingerprint: testHash("b")})
		},
		TypeTamperDetected: func(e Envelope) (Record, error) {
			return NewTamperDetected(e, schema.Tamper{Trigger: "hook", Findings: []schema.TamperFinding{
				{Client: "claude-code", Path: "~/.claude/settings.json", Key: "/hooks/PreToolUse", State: "modified"},
			}})
		},
		TypePolicyUpdated: func(e Envelope) (Record, error) {
			return NewPolicyUpdated(e, PolicyUpdate{
				PreviousPolicyHash: testHash("a"), PolicyHash: testHash("e"), BundleVersion: 7, Source: "control",
			})
		},
		TypeBundleRejected: func(e Envelope) (Record, error) { return NewBundleRejected(e, "rollback", 6) },
		TypeSyncGap: func(e Envelope) (Record, error) {
			return NewSyncGap(e, schema.Gap{FromSeq: 1, ToSeq: 2, Count: 2, Reason: "queue_age"})
		},
		TypeError: func(e Envelope) (Record, error) {
			return NewError(e, schema.EventError{Code: "log.torn_tail", Message: "Discarded an incomplete last line."})
		},
	}
}

// sealed seals rec as the first record of a chain, requires the line to match the published
// schema and to verify, and returns its members.
func sealed(t *testing.T, rec Record) map[string]any {
	t.Helper()

	a, err := chain.NewAppender(chain.EventLog(), chain.GenesisLink())
	if err != nil {
		t.Fatalf("NewAppender: %v", err)
	}

	line, err := Seal(a, rec)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	if err := schema.Validate(schema.EventV1, line); err != nil {
		t.Fatalf("record does not match event-v1: %v\n%s", err, line)
	}

	v, err := chain.NewVerifier(chain.EventLog(), chain.GenesisLink())
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	if _, err := v.Verify(line); err != nil {
		t.Fatalf("record does not verify: %v", err)
	}

	var members map[string]any
	if err := json.Unmarshal(line, &members); err != nil {
		t.Fatalf("decode line: %v", err)
	}

	return members
}

// must returns the record of a constructor call, or fails the test.
func must(t *testing.T) func(Record, error) Record {
	t.Helper()

	return func(rec Record, err error) Record {
		t.Helper()

		if err != nil {
			t.Fatalf("constructor: %v", err)
		}

		return rec
	}
}

// at returns the member of m at the dotted path, and whether it is present.
func at(m map[string]any, path string) (any, bool) {
	var cur any = m
	for _, name := range strings.Split(path, ".") {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}

		if cur, ok = obj[name]; !ok {
			return nil, false
		}
	}

	return cur, true
}

// hasNull reports whether v contains a JSON null anywhere.
func hasNull(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case map[string]any:
		for _, item := range x {
			if hasNull(item) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(x, hasNull)
	}

	return false
}

// TestTypesAreTheTableOfSection83 pins the event types to the guard-runtime §8.3 table.
func TestTypesAreTheTableOfSection83(t *testing.T) {
	t.Parallel()

	want := []Type{
		"guard.decision", "guard.outcome", "guard.applied", "guard.removed", "guard.paused", "guard.resumed",
		"guard.trusted", "guard.untrusted", "guard.grant.created", "guard.grant.consumed", "guard.grant.expired",
		"guard.exception.added", "guard.exception.removed", "guard.tamper.detected", "guard.policy.updated",
		"guard.bundle.rejected", "guard.sync.gap", "guard.error", "guard.input_mismatch",
	}
	if got := Types(); !slices.Equal(got, want) {
		t.Errorf("Types() = %v, want %v", got, want)
	}

	b := builders()
	for _, typ := range want {
		if b[typ] == nil {
			t.Errorf("no constructor under test for %s", typ)
		}
	}
}

// TestEveryTypeAtEveryLevelValidates: a record of every event type,
// built at each detail level, matches schemas/event-v1.schema.json. It also checks the rules the
// schema cannot express: absent rather than null, no device_id or user_id, the constructor's own
// type, and "detail" being the level of the hashed part (never "full").
func TestEveryTypeAtEveryLevelValidates(t *testing.T) {
	t.Parallel()

	levels := []struct {
		log, maxUpload Level
		detail         string
	}{
		{Minimal, "", "minimal"},
		{Standard, "", "standard"},
		{Full, "", "standard"},
		{Full, Minimal, "minimal"},
	}

	for typ, build := range builders() {
		for _, lv := range levels {
			t.Run(string(typ)+"/"+string(lv.log)+"/"+string(lv.maxUpload), func(t *testing.T) {
				t.Parallel()

				got := sealed(t, must(t)(build(testEnv(lv.log, lv.maxUpload))))

				if got["type"] != string(typ) || got["detail"] != lv.detail {
					t.Errorf("type, detail = %v, %v; want %s, %s", got["type"], got["detail"], typ, lv.detail)
				}

				if got["schema"] != "secruna.event/v1" || got["ts"] != "2026-11-22T14:31:09.623Z" || got["id"] != testID {
					t.Errorf("envelope = %v, %v, %v", got["schema"], got["ts"], got["id"])
				}

				if hasNull(got) {
					t.Errorf("record carries a null member: %v", got)
				}

				for _, name := range []string{"device_id", "user_id"} {
					if _, ok := got[name]; ok {
						t.Errorf("the device wrote %s", name)
					}
				}
			})
		}
	}
}

// TestDetailLevelMemberSets is the §8.4 table: which member groups a
// decision record carries in its hashed part and under local, per configured level and upload cap.
func TestDetailLevelMemberSets(t *testing.T) {
	t.Parallel()

	// The members that the §8.4 table reserves for standard, a sample of those it gives minimal,
	// and where the two upper levels go under local.
	standardMembers := []string{
		"summary", "summary_truncated", "paths", "paths_unresolved", "hosts", "cwd", "repo.root", "repo.branch",
		"mcp.arg_keys",
	}
	minimalMembers := []string{
		"client", "native_tool", "kind", "session_mode", "shell.class", "shell.program", "mcp.server", "mcp.tool",
		"secrets", "decision", "rule_id", "reason", "matched_rules", "policy_hash", "action_fingerprint", "repo.remote",
	}
	localStandard := []string{
		"local.summary", "local.summary_truncated", "local.paths", "local.paths_unresolved", "local.hosts", "local.cwd",
		"local.repo_root", "local.branch", "local.arg_keys",
	}
	localFull := []string{"local.args_redacted", "local.args_truncated"}

	tests := []struct {
		name           string
		log, maxUpload Level
		present        [][]string
		absent         [][]string
		localLevel     string
	}{
		{"minimal", Minimal, "", [][]string{minimalMembers}, [][]string{standardMembers, {"local"}}, ""},
		{"standard", Standard, "", [][]string{minimalMembers, standardMembers}, [][]string{{"local"}}, ""},
		{"default is standard", "", "", [][]string{minimalMembers, standardMembers}, [][]string{{"local"}}, ""},
		{
			"full", Full, "",
			[][]string{minimalMembers, standardMembers, localFull},
			[][]string{localStandard, {"args_redacted", "args_truncated"}},
			"full",
		},
		{
			"standard capped to minimal", Standard, Minimal,
			[][]string{minimalMembers, localStandard},
			[][]string{standardMembers, localFull},
			"standard",
		},
		{
			"full capped to minimal", Full, Minimal,
			[][]string{minimalMembers, localStandard, localFull},
			[][]string{standardMembers},
			"full",
		},
		{"minimal under a standard cap", Minimal, Standard, [][]string{minimalMembers}, [][]string{standardMembers, {"local"}}, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := sealed(t, must(t)(NewDecision(testEnv(tc.log, tc.maxUpload), testCall(), testDecision(), testResolved())))

			for _, path := range slices.Concat(tc.present...) {
				if _, ok := at(got, path); !ok {
					t.Errorf("member %s is absent", path)
				}
			}

			for _, path := range slices.Concat(tc.absent...) {
				if _, ok := at(got, path); ok {
					t.Errorf("member %s is present", path)
				}
			}

			if level, _ := at(got, "local.level"); tc.localLevel != "" && level != tc.localLevel {
				t.Errorf("local.level = %v, want %s", level, tc.localLevel)
			}
		})
	}
}

// TestEmptyArraysOnDecisionRecords is §8.2 rule 3: secrets, paths, hosts and matched_rules are
// written as empty arrays, so that "none found" differs from "not recorded"; at minimal the
// hashed part has no paths or hosts at all.
func TestEmptyArraysOnDecisionRecords(t *testing.T) {
	t.Parallel()

	call := testCall()
	call.Secrets, call.Paths, call.Hosts = nil, nil, nil
	dec := testDecision()
	dec.MatchedRules = nil

	tests := []struct {
		name           string
		log, maxUpload Level
		empty          []string
		absent         []string
	}{
		{"standard", Standard, "", []string{"secrets", "paths", "hosts", "matched_rules"}, nil},
		{"minimal", Minimal, "", []string{"secrets", "matched_rules"}, []string{"paths", "hosts"}},
		{
			"capped", Standard, Minimal,
			[]string{"secrets", "matched_rules", "local.paths", "local.hosts"},
			[]string{"paths", "hosts"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := sealed(t, must(t)(NewDecision(testEnv(tc.log, tc.maxUpload), call, dec, testResolved())))

			for _, path := range tc.empty {
				if v, ok := at(got, path); !ok || len(v.([]any)) != 0 || v == nil {
					t.Errorf("%s = %v (present %t), want []", path, v, ok)
				}
			}

			for _, path := range tc.absent {
				if _, ok := at(got, path); ok {
					t.Errorf("member %s is present", path)
				}
			}
		})
	}
}

// TestHashIgnoresLocal is §8.2 rule 1: the hash of a record is the same
// with and without the member local.
func TestHashIgnoresLocal(t *testing.T) {
	t.Parallel()

	standard := must(t)(NewDecision(testEnv(Standard, ""), testCall(), testDecision(), testResolved()))
	full := must(t)(NewDecision(testEnv(Full, ""), testCall(), testDecision(), testResolved()))

	if standard.Local != nil || full.Local == nil || full.Local.ArgsRedacted == "" {
		t.Fatalf("local: standard %+v, full %+v; want none and one with args_redacted", standard.Local, full.Local)
	}

	removed := full
	removed.Local = nil
	added := standard
	added.Local = &schema.EventLocal{Level: "full", ArgsRedacted: "{}"}

	want := sealed(t, standard)["hash"]
	for name, rec := range map[string]Record{"full": full, "local removed": removed, "local added": added} {
		if got := sealed(t, rec)["hash"]; got != want {
			t.Errorf("%s: hash = %v, want %v", name, got, want)
		}
	}

	changed := standard
	changed.Summary = "another summary"

	if got := sealed(t, changed)["hash"]; got == want {
		t.Errorf("hash did not change with a hashed member")
	}
}

// TestChainID is §8.2 rule 2: chain_id (and os with it) is written on guard.applied and on the
// first record of a daily file, and nowhere else; a record that needs it is refused without it.
func TestChainID(t *testing.T) {
	t.Parallel()

	b := builders()
	first := testEnv(Standard, "")
	first.FirstOfFile = true
	none := first
	none.ChainID = ""

	tests := []struct {
		name string
		typ  Type
		env  Envelope
		want bool
	}{
		{"applied", TypeApplied, testEnv(Standard, ""), true},
		{"first of file", TypeDecision, first, true},
		{"first of file, error", TypeError, first, true},
		{"later decision", TypeDecision, testEnv(Standard, ""), false},
		{"later removed", TypeRemoved, testEnv(Standard, ""), false},
	}

	for _, tc := range tests {
		got := sealed(t, must(t)(b[tc.typ](tc.env)))
		_, hasID := got["chain_id"]
		_, hasOS := got["os"]

		if hasID != tc.want || hasOS != tc.want || (tc.want && got["chain_id"] != testChainID) {
			t.Errorf("%s: chain_id %v, os %v; want present %t", tc.name, got["chain_id"], got["os"], tc.want)
		}
	}

	if _, err := b[TypeDecision](none); !errors.Is(err, ErrInvalid) {
		t.Errorf("first record of a file without chain_id: err = %v, want ErrInvalid", err)
	}

	none.FirstOfFile = false
	if _, err := b[TypeApplied](none); !errors.Is(err, ErrInvalid) {
		t.Errorf("guard.applied without chain_id: err = %v, want ErrInvalid", err)
	}
}

// TestDecisionMembersAreCopied: the members of secruna.decision/v1 (policy-language A.7) reach
// the record, with would; "ask" and the fingerprint of a secret do not.
func TestDecisionMembersAreCopied(t *testing.T) {
	t.Parallel()

	yes, version := true, 7
	dec := testDecision()
	dec.Decision, dec.Enforced, dec.Mode, dec.Route = "auto", false, "observe", "self"
	dec.Ask = &schema.AskOptions{TimeoutS: 60}
	dec.Would = &schema.Would{Decision: "ask", Route: "self", RuleID: "org/ask-push", Reason: "Ask first."}
	dec.ExceptionID, dec.DefaultUsed, dec.BundleVersion = "exc-1", "shell.publish", &version
	dec.UnattendedTransform, dec.SkipNativePrompt, dec.CompileNotes = &yes, &yes, []string{"identity_mismatch"}
	dec.SessionMode = "unattended"

	res := Resolved{
		Resolution: "approver_pending", DecisionRef: testRef, Paused: true, DurationMS: 12,
		Approval: &schema.Approval{RequestID: "apr_01m81tp1hqe00r000002f3eydh"},
		Failure:  &schema.Failure{Kind: "control_unreachable"},
	}

	got := sealed(t, must(t)(NewDecision(testEnv(Standard, ""), testCall(), dec, res)))

	want := map[string]any{
		"decision": "auto", "enforced": false, "mode": "observe", "route": "self", "rule_id": "org/no-push",
		"reason": "Agents do not publish.", "exception_id": "exc-1", "default_used": "shell.publish",
		"bundle_version": float64(7), "unattended_transform": true, "skip_native_prompt": true,
		"session_mode": "unattended", "policy_hash": testHash("a"), "action_fingerprint": testHash("b"),
		"would.decision": "ask", "would.route": "self", "would.rule_id": "org/ask-push", "would.reason": "Ask first.",
		"resolution": "approver_pending", "decision_ref": testRef, "paused": true, "duration_ms": float64(12),
		"approval.request_id": "apr_01m81tp1hqe00r000002f3eydh", "failure.kind": "control_unreachable",
	}
	for path, w := range want {
		if v, _ := at(got, path); v != w {
			t.Errorf("%s = %v, want %v", path, v, w)
		}
	}

	if notes, _ := at(got, "compile_notes"); len(notes.([]any)) != 1 {
		t.Errorf("compile_notes = %v", notes)
	}

	if _, ok := got["ask"]; ok {
		t.Errorf("the record carries the decision's ask options")
	}

	if secret := got["secrets"].([]any)[0].(map[string]any); len(secret) != 2 || secret["pattern"] != "slack_token" {
		t.Errorf("secrets[0] = %v, want pattern and where only", secret)
	}
}

// TestOutcomeCarriesNoToolOutput (FR-3.24): an outcome record has the outcome and the duration,
// and none of the members that describe the input.
func TestOutcomeCarriesNoToolOutput(t *testing.T) {
	t.Parallel()

	ms := int64(41)
	call := testCall()
	call.PathsAbs = &schema.PathsAbs{CWD: "/tmp/acme", RepoRoot: "/tmp/acme", Paths: []string{"/tmp/acme/app"}}
	for _, env := range []Envelope{
		testEnv(Minimal, ""), testEnv(Standard, ""), testEnv(Full, ""),
		testEnv(Standard, Minimal), testEnv(Full, Minimal),
	} {
		t.Run(string(env.LogDetail)+"/"+string(env.MaxUploadDetail), func(t *testing.T) {
			rec := must(t)(NewOutcome(env, call, Outcome{
				Outcome: "failure", ToolDurationMS: &ms, ActionFingerprint: testHash("b"), DecisionEventID: testID,
			}))
			got := sealed(t, rec)

			if got["outcome"] != "failure" || got["tool_duration_ms"] != float64(41) || got["decision_event_id"] != testID {
				t.Errorf("outcome members = %v, %v, %v", got["outcome"], got["tool_duration_ms"], got["decision_event_id"])
			}

			for _, name := range []string{"summary", "paths", "hosts", "secrets", "local", "shell", "mcp", "decision", "cwd", "repo"} {
				if _, ok := got[name]; ok {
					t.Errorf("an outcome record carries %s", name)
				}
			}
		})
	}
}

// TestInvalidInputBuildsNoRecord: a constructor fails closed. An envelope, a level or a payload
// that cannot give a valid record gives ErrInvalid and no record, and Seal refuses a record that
// carries device_id or user_id (§8.2 rule 4).
func TestInvalidInputBuildsNoRecord(t *testing.T) {
	t.Parallel()

	env := testEnv(Standard, "")
	edit := func(f func(*Envelope)) Envelope {
		e := env
		f(&e)

		return e
	}
	noRule := testDecision()
	noRule.RuleID = ""

	tests := map[string]func() (Record, error){
		"bad id": func() (Record, error) { return NewResumed(edit(func(e *Envelope) { e.ID = "evt_1" }), "expiry") },
		// conventions §3: 128 bits in 26 characters, so the first is 0-7; Control refuses any other
		// (INC-20261213-enrol: secruna 0.1.0 to 0.1.3 wrote random 26 characters, e.g. this id).
		"id Control refuses": func() (Record, error) {
			return NewResumed(edit(func(e *Envelope) { e.ID = "evt_th6xw0z1y465b0ssm33nkspkgr" }), "expiry")
		},
		"zero id": func() (Record, error) {
			return NewResumed(edit(func(e *Envelope) { e.ID = "evt_" + strings.Repeat("0", 26) }), "expiry")
		},
		"zero time":  func() (Record, error) { return NewResumed(edit(func(e *Envelope) { e.TS = time.Time{} }), "expiry") },
		"no version": func() (Record, error) { return NewResumed(edit(func(e *Envelope) { e.Version = "" }), "expiry") },
		"unknown level": func() (Record, error) {
			return NewResumed(edit(func(e *Envelope) { e.LogDetail = "verbose" }), "expiry")
		},
		"full as cap": func() (Record, error) {
			return NewResumed(edit(func(e *Envelope) { e.MaxUploadDetail = Full }), "expiry")
		},
		"no ended_by":    func() (Record, error) { return NewResumed(env, "") },
		"no rule":        func() (Record, error) { return NewDecision(env, testCall(), noRule, testResolved()) },
		"no resolution":  func() (Record, error) { return NewDecision(env, testCall(), testDecision(), Resolved{}) },
		"no outcome":     func() (Record, error) { return NewOutcome(env, testCall(), Outcome{ActionFingerprint: testHash("b")}) },
		"no clients":     func() (Record, error) { return NewApplied(env, Applied{Scope: "user"}) },
		"no reason":      func() (Record, error) { return NewPaused(env, testTime(), "") },
		"no policy hash": func() (Record, error) { return NewTrusted(env, "~/src/app", "") },
		"no ref":         func() (Record, error) { return NewGrantExpired(env, Grant{}) },
		"no grant rule":  func() (Record, error) { return NewGrantCreated(env, Grant{DecisionRef: testRef}) },
		"no expiry":      func() (Record, error) { return NewExceptionAdded(env, Exception{ID: "exc-1", RuleID: "org/x"}) },
		"no findings":    func() (Record, error) { return NewTamperDetected(env, schema.Tamper{}) },
		"no source":      func() (Record, error) { return NewPolicyUpdated(env, PolicyUpdate{PolicyHash: testHash("a")}) },
		"no rejection":   func() (Record, error) { return NewBundleRejected(env, "", 3) },
		"no gap reason":  func() (Record, error) { return NewSyncGap(env, schema.Gap{FromSeq: 1, ToSeq: 1, Count: 1}) },
		"no error code":  func() (Record, error) { return NewError(env, schema.EventError{}) },
	}

	for name, build := range tests {
		if rec, err := build(); !errors.Is(err, ErrInvalid) || rec.Type != "" {
			t.Errorf("%s: record type %q, err = %v; want no record and ErrInvalid", name, rec.Type, err)
		}
	}

	a, err := chain.NewAppender(chain.EventLog(), chain.GenesisLink())
	if err != nil {
		t.Fatalf("NewAppender: %v", err)
	}

	for _, set := range []func(*Record){
		func(r *Record) { r.DeviceID = "dev_01m81tp1hqe00r000002f3eydh" },
		func(r *Record) { r.UserID = "usr_01m81tp1hqe00r000002f3eydh" },
	} {
		rec := must(t)(NewResumed(env, "expiry"))
		set(&rec)

		if line, err := Seal(a, rec); !errors.Is(err, ErrInvalid) || line != nil || a.Head() != chain.GenesisLink() {
			t.Errorf("Seal with device_id or user_id: line %q, err = %v, head %+v", line, err, a.Head())
		}
	}
}

// TestSealKeepsIntegersExact: an integer that a double cannot hold is refused by the chain, not
// rounded into another value under a valid hash.
func TestSealKeepsIntegersExact(t *testing.T) {
	t.Parallel()

	a, err := chain.NewAppender(chain.EventLog(), chain.GenesisLink())
	if err != nil {
		t.Fatalf("NewAppender: %v", err)
	}

	for _, n := range []int64{1<<53 - 1, 1 << 53, 1<<53 + 1, 1<<53 + 2} {
		rec := must(t)(NewSyncGap(testEnv(Standard, ""), schema.Gap{FromSeq: 1, ToSeq: n, Count: n, Reason: "retention"}))
		head := a.Head()
		line, err := Seal(a, rec)
		if n == 1<<53+1 {
			if !errors.Is(err, canon.ErrInvalid) || line != nil || a.Head() != head {
				t.Errorf("inexact integer: error %v, bytes %d, head changed %t", err, len(line), a.Head() != head)
			}
			continue
		}
		if err != nil {
			t.Fatalf("exact integer: Seal: %v", err)
		}
		var got Record
		if err := json.Unmarshal(line, &got); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if got.Gap == nil || got.Gap.ToSeq != n || got.Gap.Count != n || a.Head().Seq != head.Seq+1 {
			t.Error("Seal changed an exact integer or did not advance the chain")
		}
	}
}

// TestSplit is the level rule of §8.4: hashed = min(log.detail, standard, max_upload_detail),
// and the local level is the configured one when it adds something.
func TestSplit(t *testing.T) {
	t.Parallel()

	tests := []struct {
		log, maxUpload, hashed, local Level
		ok                            bool
	}{
		{"", "", Standard, "", true},
		{Minimal, "", Minimal, "", true},
		{Standard, "", Standard, "", true},
		{Full, "", Standard, Full, true},
		{Minimal, Minimal, Minimal, "", true},
		{Standard, Minimal, Minimal, Standard, true},
		{Full, Minimal, Minimal, Full, true},
		{Minimal, Standard, Minimal, "", true},
		{Full, Standard, Standard, Full, true},
		{"verbose", "", "", "", false},
		{Standard, Full, "", "", false},
		{Standard, "none", "", "", false},
	}

	for _, tc := range tests {
		hashed, local, err := Split(tc.log, tc.maxUpload)
		if hashed != tc.hashed || local != tc.local || (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrInvalid)) {
			t.Errorf("Split(%q, %q) = %q, %q, %v; want %q, %q, ok %t", tc.log, tc.maxUpload, hashed, local, err, tc.hashed, tc.local, tc.ok)
		}
	}
}

// TestTamperPathForm (SEC-152): a finding path under Envelope.UserHome is written with "~", any
// other path as it is given, and the findings of the caller are not changed.
func TestTamperPathForm(t *testing.T) {
	home := t.TempDir()
	settings := filepath.Join(home, ".claude", "settings.json")
	outside := filepath.Join(filepath.Dir(home), "elsewhere", "hooks.json")
	given := []schema.TamperFinding{
		{Client: "claude-code", Path: settings, State: "modified"},
		{Client: "secruna", Path: home, Key: "SECRUNA_HOME", State: "env_redirect"},
		{Client: "codex", Path: outside, State: "removed"},
		{Client: "secruna", Path: "state/applied.json", State: "unreadable"},
	}
	for _, tc := range []struct {
		name, home string
		want       []string
	}{
		{"under the home directory", home, []string{"~/.claude/settings.json", "~", outside, "state/applied.json"}},
		{"home directory unknown", "", []string{settings, home, outside, "state/applied.json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			findings := slices.Clone(given)
			env := Envelope{ID: "evt_01jd4a8z5w0f3k6n9q2t5w8z1c", TS: time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC), Version: "0.1.0", UserHome: tc.home}
			rec, err := NewTamperDetected(env, schema.Tamper{Trigger: "hook", Findings: findings})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range rec.Tamper.Findings {
				got = append(got, f.Path)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("paths = %q, want %q", got, tc.want)
			}
			if !slices.Equal(findings, given) {
				t.Errorf("the caller's findings changed: %+v, want %+v", findings, given)
			}
		})
	}
}
