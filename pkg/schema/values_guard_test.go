// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Placeholder values that match the patterns of the Guard schemas.
const (
	testID26    = "00000000000000000000000000"
	testEventID = "evt_" + testID26
	testSHA256  = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	testTS      = "2026-11-22T14:31:51.733Z"
)

func ptr[T any](v T) *T { return &v }

// fullMatchedRule sets every member of a matched rule.
func fullMatchedRule() MatchedRule {
	return MatchedRule{
		RuleID: "user/push", Layer: "user", Decision: "ask(self)", Mode: "observe", Status: "relaxed", RelaxedBy: "repo/push",
	}
}

// fullDecision sets every member of a decision record. An optional boolean
// points to false, so that a dropped zero value shows.
func fullDecision() Decision {
	return Decision{
		Schema: "secruna.decision/v1", Decision: "ask", Enforced: true, Mode: "enforce", Route: "approvers:platform",
		Ask: &AskOptions{
			TimeoutS: 600, HoldS: 50, TwoPerson: true, AllowSelfApproval: true, OnUnreachable: "deny",
			Context: "redacted", IncludeDiff: true, GrantValidS: ptr(300),
		},
		SkipNativePrompt: ptr(false), RuleID: "org/push", Reason: "A push needs an approval.", AgentHint: "Open a pull request.",
		Would:        &Would{Decision: "blocked", Route: "self", RuleID: "user/push", Reason: "Pushes are blocked."},
		MatchedRules: []MatchedRule{fullMatchedRule()}, ExceptionID: "exc_1", DefaultUsed: "shell.outbound",
		UnattendedTransform: ptr(false), PolicyHash: testSHA256, BundleVersion: ptr(1), SessionMode: "interactive",
		ActionFingerprint: testSHA256, CompileNotes: []string{"hook"},
	}
}

// fullEvent sets every member of an event record. No writer emits all the
// payloads in one record; the schema allows it. An optional boolean or count
// points to its zero value, so that a dropped zero value shows.
func fullEvent() Event {
	return Event{
		Schema: "secruna.event/v1", ID: testEventID, Seq: 1, PrevHash: testSHA256, Hash: testSHA256, TS: testTS,
		Type: "guard.decision", ChainID: "00000000-0000-7000-8000-000000000000", SecrunaVersion: "0.1.0", OS: "linux",
		Detail: "standard", DeviceID: "dev_" + testID26, UserID: "usr_" + testID26,
		Client: "claude-code", ClientVersion: "2.1.327", NativeEvent: "PreToolUse", NativeTool: "Bash", ToolUseID: "toolu_1",
		Kind: "shell", SessionID: "s1", SessionMode: "interactive", SessionModeSource: "default", ClientPermission: "default",
		CWD:  ".",
		Repo: &Repo{Remote: "github.com/acme/app", Root: ".", Branch: "main"},
		Shell: &EventShell{
			Class: "outbound", Tags: []string{"network"}, Program: "git", Subcommand: "push", Programs: []string{"git"}, Dialect: "posix",
		},
		Summary: "git push", SummaryTruncated: ptr(false), Paths: []string{"a.txt"}, PathsUnresolved: ptr(0), Hosts: []string{"example.com"},
		MCP: &EventMCP{
			Server: "files", ServerIdentity: "sl1:" + testID26, IdentityMismatch: ptr(false), Tool: "read", ArgKeys: []string{"path"},
		},
		Secrets:  []EventSecret{{Pattern: "github_token", Where: "command"}},
		Decision: "ask", Enforced: ptr(false), Route: "self", RuleID: "user/push", Reason: "A push needs a confirmation.",
		MatchedRules: []MatchedRule{fullMatchedRule()}, ExceptionID: "exc_1", DefaultUsed: "shell.outbound", PolicyHash: testSHA256,
		BundleVersion: ptr(1), Mode: "enforce", Paused: ptr(false), ActionFingerprint: testSHA256, CompileNotes: []string{"hook"},
		Resolution: "approver_pending", DecisionRef: "d_000000",
		Approval: &Approval{
			RequestID: "apr_" + testID26, DisplayID: "r_000000", Group: "platform", State: "pending", ExpiresAt: testTS,
			ChangedBindings: []string{"git.head"}, FingerprintVersion: 2,
		},
		Failure: &Failure{Kind: "policy_invalid", Code: "parse"}, DurationMS: ptr(int64(0)), Outcome: "success",
		ToolDurationMS: ptr(int64(0)), DecisionEventID: testEventID,
		Lifecycle: &Lifecycle{
			Clients: []string{"codex"}, Scope: "user", ManifestSHA256: testSHA256, FilesChanged: ptr(0), ByteIdentical: ptr(false),
			Until: testTS, Reason: "maintenance", EndedBy: "expiry", RepoRoot: "~/app", PolicySHA256: testSHA256, DecisionRef: "d_000000",
			GrantExpiresAt: testTS, ExceptionID: "exc_1", Expires: "2026-12-31", PreviousPolicyHash: testSHA256, PolicyHash: testSHA256,
			BundleVersion: ptr(1), Source: "control", Rejection: "rollback",
		},
		Tamper: &Tamper{
			Trigger: "doctor", Findings: []TamperFinding{{Client: "cursor", Path: "~/.cursor/hooks.json", Key: "hooks", State: "modified"}},
		},
		Gap:   &Gap{FromSeq: 1, ToSeq: 2, Count: 2, Bytes: ptr(int64(0)), LastHash: testSHA256, Reason: "queue_age"},
		Error: &EventError{Code: "log", Message: "tail cut", BytesDiscarded: ptr(int64(0))},
		Local: &EventLocal{
			Level: "full", Summary: "git push", SummaryTruncated: ptr(false), Paths: []string{"a.txt"}, PathsUnresolved: ptr(0),
			Hosts: []string{"example.com"}, CWD: ".", RepoRoot: ".", Branch: "main", ArgKeys: []string{"path"}, ArgsRedacted: "{}",
			ArgsTruncated: ptr(false), PathsAbs: &PathsAbs{CWD: "/srv/app", RepoRoot: "/srv/app", Paths: []string{"/srv/app/a.txt"}},
		},
		Would:               &Would{Decision: "blocked", Route: "self", RuleID: "user/push", Reason: "Pushes are blocked."},
		UnattendedTransform: ptr(false), SkipNativePrompt: ptr(false),
		Mismatch: &InputMismatch{DecisionEventID: testEventID, EvaluatedFingerprint: testSHA256, ExecutedFingerprint: testSHA256},
	}
}

func encode(t *testing.T, v any) []byte {
	t.Helper()

	out, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %T: %v", v, err)
	}

	return out
}

// missing returns the pointers of the members that node, a part of the schema
// root, describes and value does not hold. An empty array is reported too,
// because its items are not seen.
func missing(root, node map[string]any, value any, at string) []string {
	if ref, ok := node["$ref"].(string); ok {
		defs, _ := root["$defs"].(map[string]any)
		node, _ = defs[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any)
	}

	var out []string

	if props, ok := node["properties"].(map[string]any); ok {
		obj, _ := value.(map[string]any)

		for _, name := range slices.Sorted(maps.Keys(props)) {
			member, ok := obj[name]
			if !ok {
				out = append(out, at+"/"+name)

				continue
			}

			if prop, ok := props[name].(map[string]any); ok {
				out = append(out, missing(root, prop, member, at+"/"+name)...)
			}
		}
	}

	if items, ok := node["items"].(map[string]any); ok {
		list, _ := value.([]any)
		if len(list) == 0 {
			out = append(out, at+"/0")
		}

		for i, item := range list {
			out = append(out, missing(root, items, item, at+"/"+strconv.Itoa(i))...)
		}
	}

	return out
}

// fullRecord encodes v, requires a valid document that holds every member the
// schema describes, and requires the decoded record to equal v.
func fullRecord[T any](t *testing.T, name string, v T) {
	t.Helper()

	out := encode(t, v)
	if err := Validate(name, out); err != nil {
		t.Fatalf("Validate = %v, want nil", err)
	}

	src, ok := Source(name)
	if !ok {
		t.Fatalf("Source(%q): not embedded", name)
	}

	root, ok := generic(t, src).(map[string]any)
	if !ok {
		t.Fatalf("%s is not an object", name)
	}

	if got := missing(root, root, generic(t, out), ""); len(got) != 0 {
		t.Errorf("schema members that the encoded %T does not hold: %q", v, got)
	}

	var back T
	if err := json.Unmarshal(out, &back); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if !reflect.DeepEqual(back, v) {
		t.Errorf("round trip changed the record:\n got %s\nwant %s", encode(t, back), out)
	}
}

// TestGuardFullRecords: a Decision and an Event built from Go values with
// every member set are valid, hold every member of their schema, and survive a
// round trip. A member that is added to a schema and not to its type fails here.
func TestGuardFullRecords(t *testing.T) {
	t.Parallel()

	t.Run(DecisionV1, func(t *testing.T) {
		t.Parallel()
		fullRecord(t, DecisionV1, fullDecision())
	})

	t.Run(EventV1, func(t *testing.T) {
		t.Parallel()
		fullRecord(t, EventV1, fullEvent())
	})
}

// TestEventNestedUnknownMember: the open objects inside an event ignore an
// unknown member, as the record itself does; the closed ones refuse it at its
// pointer (conventions §6 rule 2).
func TestEventNestedUnknownMember(t *testing.T) {
	t.Parallel()

	tests := []struct {
		path string // members and array indexes from the record to the object
		open bool
	}{
		{"repo", true},
		{"shell", true},
		{"mcp", true},
		{"matched_rules/0", true},
		{"approval", true},
		{"lifecycle", true},
		{"tamper", true},
		{"tamper/findings/0", false},
		{"secrets/0", false},
		{"failure", false},
		{"gap", false},
		{"error", false},
		{"local", false},
		{"local/paths_abs", false},
		{"would", false},
		{"mismatch", false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()

			doc := generic(t, encode(t, fullEvent()))
			node := doc

			for _, step := range strings.Split(tt.path, "/") {
				if list, ok := node.([]any); ok {
					i, err := strconv.Atoi(step)
					if err != nil || i >= len(list) {
						t.Fatalf("no item %q", step)
					}

					node = list[i]

					continue
				}

				obj, _ := node.(map[string]any)
				node = obj[step]
			}

			obj, ok := node.(map[string]any)
			if !ok {
				t.Fatalf("%s is not an object", tt.path)
			}

			obj["x_unknown"] = true
			changed := encode(t, doc)
			err := Validate(EventV1, changed)

			if tt.open {
				if err != nil {
					t.Fatalf("Validate = %v, want nil", err)
				}

				// The reader ignores the member and keeps all the others.
				var got Event
				if err := json.Unmarshal(changed, &got); err != nil {
					t.Fatalf("decode: %v", err)
				}

				if want := fullEvent(); !reflect.DeepEqual(got, want) {
					t.Errorf("decoded event = %s, want %s", encode(t, got), encode(t, want))
				}

				return
			}

			want := []Problem{{Pointer: "/" + tt.path + "/x_unknown", Keyword: "additionalProperties"}}

			var verr *ValidationError
			if !errors.As(err, &verr) || !reflect.DeepEqual(verr.Problems, want) {
				t.Fatalf("Validate = %v, want exactly %+v", err, want)
			}
		})
	}
}

// TestGuardEncodingLimits pins the documented limits of the encoding: a nil
// required slice is refused and never read as "no entries", an empty one is
// kept, and an optional string that is present and empty reads as absent.
func TestGuardEncodingLimits(t *testing.T) {
	t.Parallel()

	d := fullDecision()
	d.MatchedRules = nil

	want := []Problem{{Pointer: "/matched_rules", Keyword: "type"}}

	var verr *ValidationError
	if err := Validate(DecisionV1, encode(t, d)); !errors.As(err, &verr) || !reflect.DeepEqual(verr.Problems, want) {
		t.Errorf("Validate(nil matched_rules) = %v, want exactly %+v", err, want)
	}

	d.MatchedRules, d.CompileNotes = []MatchedRule{}, []string{}

	out := encode(t, d)
	if err := Validate(DecisionV1, out); err != nil {
		t.Errorf("Validate(empty slices) = %v, want nil", err)
	}

	obj, _ := generic(t, out).(map[string]any)
	for _, name := range []string{"matched_rules", "compile_notes"} {
		if list, ok := obj[name].([]any); !ok || len(list) != 0 {
			t.Errorf("%s = %v, want []", name, obj[name])
		}
	}

	doc := withMember(t, encode(t, fullEvent()), "summary", "")
	if err := Validate(EventV1, doc); err != nil {
		t.Fatalf("Validate(empty summary) = %v, want nil", err)
	}

	var ev Event
	if err := json.Unmarshal(doc, &ev); err != nil {
		t.Fatalf("decode: %v", err)
	}

	obj, _ = generic(t, encode(t, ev)).(map[string]any)
	if v, ok := obj["summary"]; ok {
		t.Errorf("summary = %v after a round trip, want it absent", v)
	}
}
