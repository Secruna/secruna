// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package event

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/schema"
)

// propertyRuns is the number of generated inputs per property (at least 1,000). The generator is
// seeded with constants, so that every run checks the same inputs; pgregory.net/rapid is not a
// dependency of the module.
const propertyRuns = 1000

// levelPairs returns the (log.detail, max_upload_detail) pairs a device can be configured with.
func levelPairs() [][2]Level {
	return [][2]Level{
		{"", ""},
		{Minimal, ""},
		{Standard, ""},
		{Full, ""},
		{Minimal, Minimal},
		{Standard, Minimal},
		{Full, Minimal},
		{Standard, Standard},
		{Full, Standard},
	}
}

// levelPair returns the level pair of generated input i: every pair gets more than 100 of 1,000.
func levelPair(i int) [2]Level { return levelPairs()[i%len(levelPairs())] }

// standardOnly transcribes the two standard-only rows of guard-runtime.md §8.4 (NFR-3.8):
// "summary ..., summary_truncated" and "paths[], paths_unresolved, hosts[], cwd, repo.root,
// repo.branch, mcp.arg_keys[]". The table explicitly permits shell.program/subcommand/programs,
// mcp.server/tool and repo.remote at minimal. Its path-form paragraph puts paths_abs in local
// only, and its secrets row allows pattern and location only (no fingerprints) at both levels.
func standardOnly() []string {
	return []string{
		"summary", "summary_truncated", "paths", "paths_unresolved", "hosts", "cwd", "repo.root", "repo.branch",
		"mcp.arg_keys",
	}
}

func pick[T any](r *rand.Rand, list ...T) T { return list[r.IntN(len(list))] }

// genText returns printable text of up to n bytes from words, digits, punctuation and some
// multi-byte characters: never a detectable secret.
func genText(r *rand.Rand, n int) string {
	var b strings.Builder
	for b.Len() < n {
		b.WriteString(pick(r, "git", "push", "src", "app", "main", "--force", "é", "→", "日本", "-", "/", ".", " ", "x"))
	}

	return b.String()[:min(b.Len(), n)]
}

// genSize returns a length that is short most of the time and sometimes beyond the member limits.
func genSize(r *rand.Rand) int {
	if r.IntN(40) == 0 {
		return 500 + r.IntN(300)
	}

	return r.IntN(40)
}

// genList returns nil, a few items, or now and then maxItems copies of one item (above the
// limits of §8.4, which the constructors cut; one value keeps the secret scanner's work small).
func genList(r *rand.Rand, maxItems int, gen func() string) []string {
	switch r.IntN(12) {
	case 0:
		return nil
	case 1:
		item := genText(r, r.IntN(20))
		if r.IntN(2) == 0 {
			item = gen()
		}

		return slices.Repeat([]string{item}, maxItems)
	default:
		out := make([]string, r.IntN(4))
		for i := range out {
			out[i] = gen()
		}

		return out
	}
}

// genCall returns the description of a random tool call: metadata members within their schema
// bounds, and the members that the constructors redact and cut at random lengths, some above
// their limits. text gives the string members that come from the tool input.
func genCall(r *rand.Rand, text func() string) Call {
	kind := pick(r, "shell", "file_read", "file_write", "mcp_call", "net_fetch", "subagent", "other")
	c := Call{
		Client: pick(r, "claude-code", "cursor", "codex"), ClientVersion: pick(r, "", "2.1.327", "3.21.18"),
		NativeEvent: pick(r, "PreToolUse", "PostToolUse", "beforeShellExecution", "preToolUse"),
		NativeTool:  pick(r, "", "Bash", "Write", "Shell", "mcp__linear__create_issue"), ToolUseID: pick(r, "", "toolu_01A1"),
		Kind: kind, SessionID: pick(r, "", "s-1"), SessionMode: pick(r, "", "interactive", "unattended"),
		SessionModeSource: pick(r, "env_explicit", "env_ci", "client_permission_mode", "client_process",
			"client_session_start", "default"),
		ClientPermissionMode: pick(r, "", "default", "bypassPermissions"),
		Summary:              text(), Paths: genList(r, 80, text), PathsUnresolved: r.IntN(3), Hosts: genList(r, 40, text),
		CWD: text(), RepoRoot: text(), RepoBranch: text(), RepoRemote: text(),
	}

	if kind == "shell" || r.IntN(4) == 0 {
		c.Shell = &schema.EventShell{
			Class:   pick(r, "", "read", "local", "unknown", "publish", "outbound"),
			Tags:    pick(r, nil, []string{}, []string{"network"}, []string{"destructive", "history_rewrite"}),
			Dialect: pick(r, "", "posix", "powershell", "cmd"), Program: text(), Subcommand: text(),
			Programs: genList(r, 40, text),
		}
	}

	if kind == "mcp_call" || r.IntN(4) == 0 {
		yes := r.IntN(2) == 0
		c.MCP = &schema.EventMCP{
			Server: pick(r, "linear", "github"), Tool: pick(r, "create_issue", "search"),
			IdentityMismatch: pick(r, nil, &yes), ArgKeys: genList(r, 8, text),
		}
	}

	for range r.IntN(70) {
		c.Secrets = append(c.Secrets, schema.Secret{
			Pattern: pick(r, "slack_token", "aws_access_key_id"), Where: pick(r, "command", "args"), Fingerprint: testHash("f"),
		})
	}

	if r.IntN(2) == 0 {
		c.PathsAbs = &schema.PathsAbs{CWD: text(), RepoRoot: text(), Paths: genList(r, 80, text)}
	}

	return c
}

// genArgs returns a random JSON value whose string values AND object keys come from text.
func genArgs(r *rand.Rand, text func() string, depth int) any {
	switch n := r.IntN(6); {
	case depth > 2 || n < 3:
		return pick[any](r, text(), text(), float64(r.IntN(100)), true, nil)
	case n < 5:
		obj := map[string]any{}
		for range 1 + r.IntN(4) {
			obj[text()] = genArgs(r, text, depth+1)
		}

		return obj
	default:
		list := make([]any, r.IntN(4))
		for i := range list {
			list[i] = genArgs(r, text, depth+1)
		}

		return list
	}
}

func genDecision(r *rand.Rand) schema.Decision {
	yes, version := r.IntN(2) == 0, 1+r.IntN(9)
	d := schema.Decision{
		Decision: pick(r, "auto", "ask", "blocked"), Enforced: r.IntN(2) == 0, Mode: pick(r, "observe", "enforce"),
		Route: pick(r, "", "self", "approvers:sec-team"), RuleID: pick(r, "org/no-push", "default/shell.read", "builtin/guard-state"),
		Reason: genText(r, genSize(r)) + "!", PolicyHash: testHash("a"), SessionMode: pick(r, "interactive", "unattended"),
		ActionFingerprint: testHash("b"), ExceptionID: pick(r, "", "exc-1"), DefaultUsed: pick(r, "", "shell.read"),
		BundleVersion: pick(r, nil, &version), CompileNotes: pick(r, nil, []string{"identity_mismatch"}),
		UnattendedTransform: pick(r, nil, &yes), SkipNativePrompt: pick(r, nil, &yes),
	}

	for range r.IntN(4) {
		d.MatchedRules = append(d.MatchedRules, schema.MatchedRule{
			RuleID: d.RuleID, Layer: pick(r, "builtin", "org", "repo"), Decision: d.Decision, Status: pick(r, "applied", "shadowed"),
		})
	}

	if r.IntN(3) == 0 {
		d.Would = &schema.Would{Decision: pick(r, "ask", "blocked"), RuleID: "org/ask-push", Reason: genText(r, genSize(r))}
	}

	return d
}

func genResolved(r *rand.Rand) Resolved {
	res := Resolved{
		Resolution: pick(r, "none", "native_prompt", "local_grant_pending", "local_grant", "approver_pending",
			"unattended_blocked", "internal_error"),
		DecisionRef: pick(r, "", testRef), Paused: r.IntN(5) == 0, DurationMS: int64(r.IntN(5000)),
	}
	if r.IntN(4) == 0 {
		res.Approval = &schema.Approval{RequestID: "apr_01m81tp1hqe00r000002f3eydh"}
	}

	if r.IntN(4) == 0 {
		res.Failure = &schema.Failure{Kind: pick(r, "control_unreachable", "deadline_exceeded")}
	}

	return res
}

// genRecords returns the decision and the outcome record of one generated call at the levels
// lv, a description of the input for failure messages, and whether the two are the first records
// of a daily file (where §8.2 rule 2 allows chain_id and os).
func genRecords(t *testing.T, r *rand.Rand, lv [2]Level, text func() string) (records []Record, desc string, first bool) {
	t.Helper()

	c := genCall(r, text)
	if r.IntN(2) == 0 {
		args, err := json.Marshal(genArgs(r, text, 0))
		if err != nil {
			t.Fatalf("encode generated args: %v", err)
		}

		c.Args = string(args)
	}

	env := testEnv(lv[0], lv[1])
	env.FirstOfFile = r.IntN(10) == 0
	ms := int64(r.IntN(100))
	desc = fmt.Sprintf("kind %s, log %q, cap %q", c.Kind, lv[0], lv[1])

	return []Record{
		must(t)(NewDecision(env, c, genDecision(r), genResolved(r))),
		must(t)(NewOutcome(env, c, Outcome{
			Outcome: pick(r, "success", "failure", "interrupted", "unknown"), ToolDurationMS: pick(r, nil, &ms),
			ActionFingerprint: testHash("b"), DecisionEventID: pick(r, "", testID),
		})),
	}, desc, env.FirstOfFile
}

// checkLine returns what is wrong with a stored line: it does not match event-v1, carries a
// null, or carries a member that its detail level does not allow (§8.4, NFR-3.8). A minimal
// hashed part has no standard-only member; local.args_redacted needs local.level full.
func checkLine(line []byte) error {
	if err := schema.Validate(schema.EventV1, line); err != nil {
		return fmt.Errorf("does not match event-v1: %w", err)
	}

	var got map[string]any
	if err := json.Unmarshal(line, &got); err != nil {
		return fmt.Errorf("not JSON: %w", err)
	}

	return checkMembers(got)
}

func checkMembers(got map[string]any) error {
	var errs []error

	if hasNull(got) {
		errs = append(errs, errors.New("carries a null member"))
	}

	if got["detail"] != string(Minimal) && got["detail"] != string(Standard) {
		errs = append(errs, fmt.Errorf("detail %v is not an uploadable level", got["detail"]))
	}

	if got["detail"] == string(Minimal) {
		for _, path := range standardOnly() {
			if _, ok := at(got, path); ok {
				errs = append(errs, fmt.Errorf("minimal record carries %s", path))
			}
		}
	}

	level, _ := at(got, "local.level")
	for _, path := range []string{"local.args_redacted", "local.args_truncated"} {
		if _, ok := at(got, path); ok && level != string(Full) {
			errs = append(errs, fmt.Errorf("%s under local.level %v", path, level))
		}
	}

	return errors.Join(errs...)
}

// forChunks runs propertyRuns generated inputs in parallel chunks; chunk k has its own generator
// seeded with (seed, k), so the inputs do not depend on scheduling. Input i is checked at
// levelPair(i).
func forChunks(t *testing.T, seed uint64, check func(t *testing.T, r *rand.Rand, i int, lv [2]Level)) {
	t.Helper()

	const chunks = 8

	for k := range chunks {
		t.Run(fmt.Sprintf("chunk-%d", k), func(t *testing.T) {
			t.Parallel()

			r := rand.New(rand.NewPCG(seed, uint64(k))) //nolint:gosec // G404: deterministic test generator, not a secret
			for i := k; i < propertyRuns; i += chunks {
				check(t, r, i, levelPair(i))
			}
		})
	}
}

// TestPropertyRecordsValidate is the first property (§22, FR-3.16, NFR-3.8): for
// generated calls, decisions and detail levels, every decision and outcome record matches
// event-v1.schema.json and a minimal record carries no standard-only member.
func TestPropertyRecordsValidate(t *testing.T) {
	t.Parallel()

	var minimal atomic.Int64

	forChunks(t, 2261, func(t *testing.T, r *rand.Rand, i int, lv [2]Level) {
		records, desc, _ := genRecords(t, r, lv, func() string { return genText(r, genSize(r)) })

		for _, rec := range records {
			if err := checkLine(sealedLine(t, rec)); err != nil {
				t.Fatalf("input %d (%s), %s: %v", i, desc, rec.Type, err)
			}

			if rec.Detail == string(Minimal) {
				minimal.Add(1)
			}
		}
	})

	t.Cleanup(func() {
		if n := minimal.Load(); n < propertyRuns/3 {
			t.Errorf("only %d minimal records among %d inputs", n, propertyRuns)
		}
	})
}

// TestPropertyAllEventTypesValidate checks the same corpus as the overhead test, including
// every lifecycle and error constructor at every level pair, with and without a file header.
// Those payloads are fixed builder examples; TestPropertyPayloadsValidate generates them.
func TestPropertyAllEventTypesValidate(t *testing.T) {
	t.Parallel()

	lines := generatedLines(t)
	seen := make(map[Type]int)
	for i, line := range lines {
		if err := checkLine(line.b); err != nil {
			t.Fatalf("generated record %d: %v", i+1, err)
		}
		var rec Record
		if err := json.Unmarshal(line.b, &rec); err != nil {
			t.Fatal(err)
		}
		seen[Type(rec.Type)]++

		// Negative control once per writer: an invalid envelope must not pass validation.
		if seen[Type(rec.Type)] == 1 && checkLine(withoutMembers(t, line.b, "ts")) == nil {
			t.Fatalf("%s without its required timestamp was accepted", rec.Type)
		}
	}
	for _, typ := range Types() {
		if seen[typ] < 2*len(levelPairs()) {
			t.Errorf("%s: checked %d records, want at least %d", typ, seen[typ], 2*len(levelPairs()))
		}
	}
	t.Logf("validated %d records across %d event types; missing-timestamp controls rejected", len(lines), len(seen))
}

// genRef returns a random decision_ref.
func genRef(r *rand.Rand) string {
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

	b := []byte("d_")
	for range 6 {
		b = append(b, alphabet[r.IntN(len(alphabet))])
	}

	return string(b)
}

func genHash(r *rand.Rand) string { return testHash(pick(r, "0", "1", "a", "b", "f")) }

func genClients(r *rand.Rand) []string {
	return pick(r, []string{"claude-code"}, []string{"cursor", "codex"}, []string{"claude-code", "cursor", "codex"})
}

func genGrant(r *rand.Rand) Grant {
	return Grant{
		DecisionRef: genRef(r), ActionFingerprint: genHash(r), RuleID: pick(r, "org/no-push", "default/mcp.unlisted"),
		Client: pick(r, "", "claude-code", "cursor", "codex"), ExpiresAt: pick(r, time.Time{}, testTime().Add(time.Duration(r.IntN(1e6))*time.Second)),
	}
}

func genTamper(r *rand.Rand) schema.Tamper {
	tamper := schema.Tamper{Trigger: pick(r, "", "hook", "status", "doctor", "sync", "apply")}
	for range 1 + r.IntN(5) {
		tamper.Findings = append(tamper.Findings, schema.TamperFinding{
			Client: pick(r, "claude-code", "cursor", "codex", "secruna"), Path: "~/" + genText(r, genSize(r)),
			Key: pick(r, "", "/hooks/"+genText(r, r.IntN(400))),
			State: pick(r, "modified", "removed", "unreadable", "hooks_disabled", "managed_precedence_discards",
				"log_truncated", "binary_missing", "env_redirect", "state_owner_mismatch"),
		})
	}

	return tamper
}

func genGap(r *rand.Rand) schema.Gap {
	from, count, size := 1+r.Int64N(1e9), 1+r.Int64N(1e6), r.Int64N(1e9)

	return schema.Gap{
		FromSeq: from, ToSeq: from + count - 1, Count: count, Bytes: pick(r, nil, &size), LastHash: pick(r, "", genHash(r)),
		Reason: pick(r, "queue_age", "queue_size", "retention", "redaction_recheck", "path_recheck"),
	}
}

// payloadTypes are the types other than decision and outcome, whose inputs genCall describes.
func payloadTypes() []Type {
	return slices.DeleteFunc(Types(), func(typ Type) bool { return typ == TypeDecision || typ == TypeOutcome })
}

// genPayload returns a record of type typ with a random payload. text gives the members that the
// constructors redact and cut: lifecycle.reason, lifecycle.repo_root, error.message and the
// native_tool of an input mismatch. Every other member stays within its schema bounds.
func genPayload(r *rand.Rand, env Envelope, typ Type, text func() string) (Record, error) {
	version := r.IntN(9)
	exception := Exception{ID: fmt.Sprintf("exc-%d", r.IntN(1e6)), Expires: "2026-12-01", RuleID: pick(r, "org/no-push", "org/no-outbound")}

	switch typ {
	case TypeApplied:
		return NewApplied(env, Applied{
			Clients: genClients(r), Scope: pick(r, "user", "project", "system"), ManifestSHA256: genHash(r),
			FilesChanged: r.IntN(50), PolicyHash: genHash(r),
		})
	case TypeRemoved:
		return NewRemoved(env, Removed{Clients: genClients(r), Scope: pick(r, "user", "project", "system"), ByteIdentical: r.IntN(2) == 0})
	case TypePaused:
		return NewPaused(env, testTime().Add(time.Duration(r.IntN(1e6))*time.Second), text())
	case TypeResumed:
		return NewResumed(env, pick(r, "command", "expiry"))
	case TypeTrusted:
		return NewTrusted(env, text(), genHash(r))
	case TypeUntrusted:
		return NewUntrusted(env, text(), genHash(r))
	case TypeGrantCreated:
		return NewGrantCreated(env, genGrant(r))
	case TypeGrantConsumed:
		return NewGrantConsumed(env, genGrant(r))
	case TypeGrantExpired:
		return NewGrantExpired(env, genGrant(r))
	case TypeExceptionAdded:
		return NewExceptionAdded(env, exception)
	case TypeExceptionRemoved:
		return NewExceptionRemoved(env, exception)
	case TypeTamperDetected:
		return NewTamperDetected(env, genTamper(r))
	case TypePolicyUpdated:
		return NewPolicyUpdated(env, PolicyUpdate{
			PreviousPolicyHash: genHash(r), PolicyHash: genHash(r), BundleVersion: version, Source: pick(r, "local", "control"),
		})
	case TypeBundleRejected:
		return NewBundleRejected(env, pick(r, "signature_invalid", "unknown_key", "rollback", "schema_invalid",
			"membership_expired", "device_mismatch", "org_mismatch", "hash_mismatch", "policy_invalid",
			"unsupported_version", "too_large", "runtime_failure"), version)
	case TypeSyncGap:
		return NewSyncGap(env, genGap(r))
	case TypeError:
		discarded := r.Int64N(1e9)

		return NewError(env, schema.EventError{
			Code: pick(r, "log.torn_tail", "guard.internal"), Message: text(), BytesDiscarded: pick(r, nil, &discarded),
		})
	case TypeInputMismatch:
		return NewInputMismatch(env, pick(r, "claude-code", "cursor", "codex"), text(), schema.InputMismatch{
			DecisionEventID: testID, EvaluatedFingerprint: testHash("a"), ExecutedFingerprint: testHash(pick(r, "b", "c", "d")),
		})
	case TypeDecision, TypeOutcome: // genRecords
	}

	return Record{}, fmt.Errorf("no payload generator for %s", typ)
}

// TestPropertyPayloadsValidate is the first property for the types that describe no tool call
// (§22, §8.3): generated lifecycle, tamper, gap, error and mismatch payloads give records that
// match event-v1 at every level pair, and the marker secret in each redacted text member of
// them never reaches the record (FR-3.12, PR-25).
func TestPropertyPayloadsValidate(t *testing.T) {
	t.Parallel()

	secret, types := markerSecret(t), payloadTypes()

	var (
		checked, redacted atomic.Int64
		combos            sync.Map
	)

	// 17 types and 9 level pairs have no common factor: 1,000 inputs reach every combination.
	forChunks(t, 2263, func(t *testing.T, r *rand.Rand, i int, lv [2]Level) {
		typ := types[i%len(types)]
		text := func() string {
			if r.IntN(2) == 0 {
				return "x" + genText(r, genSize(r))
			}

			return markedText(r, secret)
		}

		env := testEnv(lv[0], lv[1])
		env.FirstOfFile = r.IntN(10) == 0
		line := sealedLine(t, must(t)(genPayload(r, env, typ, text)))

		if err := checkLine(line); err != nil {
			t.Fatalf("input %d, log %q, cap %q, %s: %v", i, lv[0], lv[1], typ, err)
		}

		if leaks(line, secret) > 0 {
			t.Errorf("input %d, log %q, cap %q, %s: the record carries the marker secret", i, lv[0], lv[1], typ)
		}

		combos.Store([2]int{i % len(types), i % len(levelPairs())}, true)
		checked.Add(1)

		if strings.Contains(string(line), tokenStart) {
			redacted.Add(1)
		}
	})

	t.Cleanup(func() {
		t.Logf("%d records of %d types, %d with a redacted member", checked.Load(), len(types), redacted.Load())

		if checked.Load() != propertyRuns {
			t.Errorf("checked %d records, want %d", checked.Load(), propertyRuns)
		}

		reached := 0
		combos.Range(func(any, any) bool { reached++; return true })

		if want := len(types) * len(levelPairs()); reached != want {
			t.Errorf("reached %d combinations of type and level pair, want %d", reached, want)
		}

		// 5 of the 17 types have a redacted text member; about half of their inputs hold the marker.
		if redacted.Load() < propertyRuns/10 {
			t.Errorf("only %d records had something to redact", redacted.Load())
		}
	})
}

// TestPropertyPayloadsNegativeControl is the test of the test: a payload outside the schema and a
// text member that bypassed redaction are reported for every type that has one.
func TestPropertyPayloadsNegativeControl(t *testing.T) {
	t.Parallel()

	secret := markerSecret(t)
	broken := map[Type]struct{ invalid, leaking func(rec *Record) }{
		TypePaused: {
			func(rec *Record) { rec.Lifecycle.Until = "tomorrow" },
			func(rec *Record) { rec.Lifecycle.Reason = secret },
		},
		TypeTrusted: {
			func(rec *Record) { rec.Lifecycle.PolicySHA256 = "sha256:short" },
			func(rec *Record) { rec.Lifecycle.RepoRoot = "~/" + secret },
		},
		TypeUntrusted: {
			func(rec *Record) { rec.Lifecycle.RepoRoot = strings.Repeat("x", maxPath+1) },
			func(rec *Record) { rec.Lifecycle.RepoRoot = "~/" + secret },
		},
		TypeError: {
			func(rec *Record) { rec.Error.Message = strings.Repeat("x", maxReason+1) },
			func(rec *Record) { rec.Error.Message = secret },
		},
		TypeInputMismatch: {
			func(rec *Record) { rec.Mismatch.ExecutedFingerprint = "none" },
			func(rec *Record) { rec.NativeTool = secret },
		},
		TypeTamperDetected: {invalid: func(rec *Record) { rec.Tamper.Findings[0].State = "fine" }},
		TypeSyncGap:        {invalid: func(rec *Record) { rec.Gap.Reason = "unknown" }},
		TypeBundleRejected: {invalid: func(rec *Record) { rec.Lifecycle.Rejection = "unknown" }},
	}

	for typ, c := range broken {
		build := func() Record { return must(t)(builders()[typ](testEnv(Standard, ""))) }

		rec := build()
		c.invalid(&rec)

		if checkLine(sealedLine(t, rec)) == nil {
			t.Errorf("%s: a payload outside the schema was accepted", typ)
		}

		if c.leaking == nil {
			continue
		}

		rec = build()
		c.leaking(&rec)

		if leaks(sealedLine(t, rec), secret) == 0 {
			t.Errorf("%s: an unredacted member was not reported", typ)
		}
	}
}

// TestPropertyMarkerSecretAbsent is the second property (FR-3.12, PR-25, NFR-3.8): a marker
// secret placed in every string value and object key of a generated tool input appears in no
// serialised decision or outcome record. Every input runs at every level pair; the whole value,
// its 12-character prefix and its 16-character tail must all be absent.
func TestPropertyMarkerSecretAbsent(t *testing.T) {
	t.Parallel()

	secret := markerSecret(t)

	var inputs, recordsChecked, occurrences atomic.Int64

	forChunks(t, 2262, func(t *testing.T, r *rand.Rand, i int, _ [2]Level) {
		text := func() string { return markedText(r, secret) }
		c := genCall(r, text)

		// Always exercise a string value, a nested object key and top-level MCP argument keys.
		input := map[string]any{
			text(): text(),
			text(): []any{map[string]any{text(): text()}, genArgs(r, text, 0)},
		}
		args, err := json.Marshal(input)
		if err != nil {
			t.Fatalf("encode generated args: %v", err)
		}

		c.Args = string(args)
		if c.MCP != nil {
			c.MCP.ArgKeys = make([]string, 0, len(input))
			for key := range input {
				c.MCP.ArgKeys = append(c.MCP.ArgKeys, key)
			}
			slices.Sort(c.MCP.ArgKeys)
		}
		decision, resolved := genDecision(r), genResolved(r)

		for _, lv := range levelPairs() {
			env := testEnv(lv[0], lv[1])
			records := []Record{
				must(t)(NewDecision(env, c, decision, resolved)),
				must(t)(NewOutcome(env, c, Outcome{Outcome: "success", ActionFingerprint: testHash("b")})),
			}
			for _, rec := range records {
				if n := leaks(sealedLine(t, rec), secret); n > 0 {
					occurrences.Add(int64(n))
					t.Errorf("input %d, log %q, cap %q, %s: the record carries the marker secret", i, lv[0], lv[1], rec.Type)
				}
				recordsChecked.Add(1)
			}
		}

		inputs.Add(1)
	})

	t.Cleanup(func() {
		t.Logf("%d generated inputs, %d level pairs each, %d records: %d occurrences of the marker secret",
			inputs.Load(), len(levelPairs()), recordsChecked.Load(), occurrences.Load())

		if inputs.Load() < propertyRuns {
			t.Errorf("checked %d inputs, want %d", inputs.Load(), propertyRuns)
		}
		if want := int64(propertyRuns * len(levelPairs()) * 2); recordsChecked.Load() != want {
			t.Errorf("checked %d records, want %d", recordsChecked.Load(), want)
		}
	})
}

// markedText returns text that holds the marker secret, alone or between separators, sometimes
// after enough text to reach the member limits.
func markedText(r *rand.Rand, secret string) string {
	before := pick(r, "", " ", "key=", "AWS_ACCESS_KEY_ID=", "/home/alice/", "https://", "'", "\n", "--token ")
	after := pick(r, "", " ", "@example.com", "/keys.txt", "'", "\n", ",")

	head := genText(r, r.IntN(30))
	if r.IntN(50) == 0 {
		head = genText(r, 500+r.IntN(100)) // the secret lies across the cut of summary
	}

	return head + " " + before + secret + after + " " + genText(r, r.IntN(30))
}

// leaks counts full markers and substantial fragments; overlapping matches can count twice.
func leaks(line []byte, secret string) int {
	return strings.Count(string(line), secret) + strings.Count(string(line), secret[:12]) +
		strings.Count(string(line), secret[len(secret)-16:])
}

// sealedLine seals rec as the first record of a new chain and returns the stored line.
func sealedLine(t *testing.T, rec Record) []byte {
	t.Helper()

	return sealAll(t, []Record{rec})[0]
}

// TestPropertyNegativeControl is the test of the tests: a record that breaks each property is
// reported by the same checks.
func TestPropertyNegativeControl(t *testing.T) {
	t.Parallel()

	secret := markerSecret(t)
	rec := must(t)(NewDecision(testEnv(Minimal, ""), testCall(), testDecision(), testResolved()))

	if err := checkLine(sealedLine(t, rec)); err != nil {
		t.Fatalf("the unbroken minimal record fails: %v", err)
	}

	// Independent of standardOnly: dropping any entry from the checker must fail this test.
	for _, path := range []string{
		"summary", "summary_truncated", "paths", "paths_unresolved", "hosts", "cwd",
		"repo.root", "repo.branch", "mcp.arg_keys",
	} {
		var m map[string]any
		if err := json.Unmarshal(sealedLine(t, rec), &m); err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(path, ".")
		parent := m
		if len(parts) == 2 {
			parent = map[string]any{}
			m[parts[0]] = parent
		}
		parent[parts[len(parts)-1]] = "deliberately present"
		if err := checkMembers(m); err == nil || !strings.Contains(err.Error(), path) {
			t.Errorf("minimal member %s was not reported: %v", path, err)
		}
	}

	broken := map[string]func(m map[string]any){
		"standard member at minimal": func(m map[string]any) { m["paths"] = []any{"src/app.ts"} },
		"repo.root at minimal":       func(m map[string]any) { m["repo"].(map[string]any)["root"] = "." },
		"args below full":            func(m map[string]any) { m["local"] = map[string]any{"level": "standard", "args_redacted": "{}"} },
		"full as detail":             func(m map[string]any) { m["detail"] = "full" },
		"null member":                func(m map[string]any) { m["route"] = nil },
	}

	for name, breakIt := range broken {
		var m map[string]any
		if err := json.Unmarshal(sealedLine(t, rec), &m); err != nil {
			t.Fatalf("decode: %v", err)
		}

		breakIt(m)

		if checkMembers(m) == nil {
			t.Errorf("%s: checkMembers reports nothing", name)
		}
	}

	invalid := rec
	invalid.Kind = "teleport"

	if checkLine(sealedLine(t, invalid)) == nil {
		t.Error("a record with an unknown kind matches event-v1")
	}

	// Records that bypassed redaction or kept only a prefix or tail of the value.
	unredacted := must(t)(NewDecision(testEnv(Standard, ""), testCall(), testDecision(), testResolved()))
	unredacted.Summary = "aws s3 ls --key " + secret

	tail := unredacted
	tail.Summary = "…" + secret[len(secret)-16:]
	prefix := unredacted
	prefix.Summary = secret[:12] + "…"

	for i, rec := range []Record{unredacted, prefix, tail} {
		if leaks(sealedLine(t, rec), secret) == 0 {
			t.Errorf("leaks finds nothing in deliberately broken record %d", i)
		}
	}

	// Bypass redaction in the two places where a tool-input member name can be stored.
	key := must(t)(NewDecision(testEnv(Standard, ""), testCall(), testDecision(), testResolved()))
	key.MCP.ArgKeys = []string{secret}
	nestedKey := must(t)(NewDecision(testEnv(Full, ""), testCall(), testDecision(), testResolved()))
	nestedKey.Local.ArgsRedacted = `{"nested":{"` + secret + `":true}}`
	for _, rec := range []Record{key, nestedKey} {
		if leaks(sealedLine(t, rec), secret) == 0 {
			t.Error("an unredacted tool-input key was not reported")
		}
	}

	if markedText(rand.New(rand.NewPCG(1, 1)), secret) == "" || !slices.ContainsFunc(levelPairs(), func(p [2]Level) bool { //nolint:gosec // G404: test generator
		return p[0] == Full && p[1] == Minimal
	}) {
		t.Error("the generator or the level pairs lost a case")
	}
}
