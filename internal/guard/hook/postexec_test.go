// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
)

const decisionID = "evt_01jd7q3v2x9k8m4n6p0r5s7t1w"

func TestUpdatedInputFixturePipeline(t *testing.T) {
	raw, err := os.ReadFile("testdata/updated-input.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Client    string
		Pre, Post map[string]any
		Second    struct {
			Output struct {
				Input map[string]any `json:"updatedInput"`
			} `json:"hookSpecificOutput"`
		} `json:"second_hook"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(any(fixture.Second.Output.Input), fixture.Post["tool_input"]); diff != "" {
		t.Fatalf("post input differs from updatedInput: %s", diff)
	}
	for _, changed := range []bool{false, true} {
		t.Run(fmt.Sprint(changed), func(t *testing.T) {
			calls := newPostCalls(t)
			fixture.Pre["cwd"] = t.TempDir()
			fixture.Post["cwd"] = fixture.Pre["cwd"]
			fixture.Post["tool_input"] = fixture.Pre["tool_input"]
			if changed {
				fixture.Post["tool_input"] = fixture.Second.Output.Input
			}
			calls.deliver(fixture.Client, fixture.Pre)
			if out := calls.deliver(fixture.Client, fixture.Post); out.code != 0 || out.stdout != "" || out.stderr != "" {
				t.Fatalf("post-execution event changed client behaviour: %+v", out)
			}
			mismatches := calls.records("guard.input_mismatch")
			if !changed {
				if len(mismatches) != 0 {
					t.Fatal("unchanged input logged a mismatch")
				}
				return
			}
			decisions, outcomes := calls.records("guard.decision"), calls.records("guard.outcome")
			if len(mismatches) != 1 || len(decisions) != 1 || len(outcomes) != 1 {
				t.Fatalf("records: %d mismatches, %d decisions, %d outcomes", len(mismatches), len(decisions), len(outcomes))
			}
			want := map[string]any{"decision_event_id": decisions[0]["id"], "evaluated_fingerprint": decisions[0]["action_fingerprint"], "executed_fingerprint": outcomes[0]["action_fingerprint"]}
			if diff := cmp.Diff(want, mismatches[0]["mismatch"]); diff != "" {
				t.Fatalf("mismatch linkage (-want +got): %s", diff)
			}
			typ := event.Type(mismatches[0]["type"].(string))
			if typ.Class() != event.ClassTamper || !typ.ImmediateSync() {
				t.Fatal("mismatch lacks tamper classification or immediate-sync eligibility")
			}
		})
	}
}

func postFixture(t *testing.T) (PostExecution, PostExecution) {
	t.Helper()
	raw, err := os.ReadFile("testdata/updated-input.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Client    string
		Pre, Post struct {
			SessionID string          `json:"session_id"`
			ToolUseID string          `json:"tool_use_id"`
			Event     string          `json:"hook_event_name"`
			Tool      string          `json:"tool_name"`
			CWD       string          `json:"cwd"`
			Input     json.RawMessage `json:"tool_input"`
		}
		SecondHook struct {
			Output struct {
				Input json.RawMessage `json:"updatedInput"`
			} `json:"hookSpecificOutput"`
		} `json:"second_hook"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	var executedInput, updatedInput map[string]any
	if err := json.Unmarshal(f.Post.Input, &executedInput); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(f.SecondHook.Output.Input, &updatedInput); err != nil {
		t.Fatal(err)
	}
	if cmp.Diff(executedInput, updatedInput) != "" {
		t.Fatal("post input does not follow updatedInput")
	}
	pre := PostExecution{Client: f.Client, SessionID: f.Pre.SessionID, ToolUseID: f.Pre.ToolUseID, NativeEvent: f.Pre.Event, NativeTool: f.Pre.Tool, Kind: "shell", CWD: f.Pre.CWD, RepoRemote: "<local>", SessionMode: "interactive", ToolInput: f.Pre.Input}
	post := pre
	post.NativeEvent = f.Post.Event
	post.ToolInput = f.Post.Input
	post.SessionID = f.Post.SessionID
	post.ToolUseID = f.Post.ToolUseID
	return pre, post
}

// The replay uses the real local log for both the pre-decision and tamper event.
// The lookup adapter reads that log; the production decision index is a pipeline dependency.
func TestPostExecutionInputMismatchReplay(t *testing.T) {
	pre, post := postFixture(t)
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	home := privateDir(t)
	log, err := eventlog.Open(eventlog.Config{Home: home, ChainID: "019a8f3e-5c2b-7d41-9a6e-3f0b7c2d1e45", OS: "linux", Version: "0.0.0", Now: func() time.Time { return now }, NewID: func() string { return "evt_01jd7q3v2x9k8m4n6p0r5s7t1y" }})
	if err != nil {
		t.Fatal(err)
	}
	fp, err := postFingerprint(pre)
	if err != nil {
		t.Fatal(err)
	}
	envelope := event.Envelope{ID: decisionID, TS: now, Version: "0.0.0", LogDetail: event.Minimal}
	rec, err := event.NewDecision(envelope, event.Call{Client: pre.Client, NativeEvent: "PreToolUse", NativeTool: pre.NativeTool, ToolUseID: pre.ToolUseID, SessionID: pre.SessionID, Kind: pre.Kind, SessionModeSource: "default"}, schema.Decision{Decision: "ask", Mode: "enforce", SessionMode: pre.SessionMode, RuleID: testRule, Reason: testReason, PolicyHash: testFP, ActionFingerprint: fp}, event.Resolved{Resolution: "native_prompt"})
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Append(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "events", "2026-11-25.jsonl")
	executor := PostExecutor{
		Lookup: func(_ context.Context, client, session, tool string) (EvaluatedDecision, bool, error) {
			raw, err := os.ReadFile(path)
			if err != nil {
				return EvaluatedDecision{}, false, err
			}
			for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
				var r event.Record
				if err := json.Unmarshal(line, &r); err != nil {
					return EvaluatedDecision{}, false, err
				}
				if r.Type == string(event.TypeDecision) && r.Client == client && r.SessionID == session && r.ToolUseID == tool {
					return EvaluatedDecision{EventID: r.ID, Fingerprint: r.ActionFingerprint}, true, nil
				}
			}
			return EvaluatedDecision{}, false, nil
		},
		Append: func(ctx context.Context, m InputMismatch) error {
			envelope.ID = "evt_01jd7q3v2x9k8m4n6p0r5s7t1x"
			r, err := event.NewInputMismatch(envelope, m.Client, m.NativeTool, schema.InputMismatch{DecisionEventID: m.Decision.EventID, EvaluatedFingerprint: m.Decision.Fingerprint, ExecutedFingerprint: m.ExecutedFingerprint})
			if err != nil {
				return err
			}
			return log.Append(ctx, r)
		},
	}
	for _, change := range []string{"unchanged", "other-session", "other-tool", "other-client", "changed"} {
		t.Run(change, func(t *testing.T) {
			p := post
			switch change {
			case "unchanged":
				p.ToolInput = pre.ToolInput
			case "other-session":
				p.SessionID = "session-2"
			case "other-tool":
				p.ToolUseID = "tool-2"
			case "other-client":
				p.Client = "codex"
			}
			got, err := executor.Check(t.Context(), p)
			if err != nil || got != (change == "changed") {
				t.Fatalf("Check = %v, %v", got, err)
			}
		})
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
	if len(lines) != 2 {
		t.Fatalf("log lines = %d", len(lines))
	}
	var got event.Record
	if err := json.Unmarshal(lines[1], &got); err != nil {
		t.Fatal(err)
	}
	executed, err := postFingerprint(post)
	if err != nil {
		t.Fatal(err)
	}
	want := &schema.InputMismatch{DecisionEventID: decisionID, EvaluatedFingerprint: fp, ExecutedFingerprint: executed}
	if got.Type != string(event.TypeInputMismatch) || got.Client != post.Client || got.NativeTool != post.NativeTool || cmp.Diff(want, got.Mismatch) != "" {
		t.Fatalf("mismatch payload (-want +got): %s; type %s", cmp.Diff(want, got.Mismatch), got.Type)
	}
	if typ := event.Type(got.Type); typ.Class() != event.ClassTamper || !typ.ImmediateSync() {
		t.Fatal("logged input mismatch lacks tamper classification or immediate-sync eligibility")
	}
	for _, content := range []string{"git status", "git diff", "not logged", "tool_input", "tool_response"} {
		if bytes.Contains(raw, []byte(content)) {
			t.Fatalf("content leaked: %s", content)
		}
	}
}

func TestPostExecutionFingerprintAndFailures(t *testing.T) {
	pre, post := postFixture(t)
	for _, p := range []PostExecution{pre, post} {
		input, err := action.InputSHA256(p.ToolInput)
		if err != nil {
			t.Fatal(err)
		}
		a := action.Action{Client: p.Client, Kind: p.Kind, NativeTool: p.NativeTool, InputSHA256: input, CWD: p.CWD}
		a.Repo.Remote = p.RepoRemote
		a.Session.Mode = p.SessionMode
		want, err := action.Fingerprint(a)
		if err != nil {
			t.Fatal(err)
		}
		got, err := postFingerprint(p)
		if err != nil || got != want {
			t.Fatalf("fingerprint = %s, %v; want %s", got, err, want)
		}
	}
	fp, err := postFingerprint(pre)
	if err != nil {
		t.Fatal(err)
	}
	for _, failure := range []string{"missing", "null", "duplicate", "depth", "size", "lookup", "append", "bad-decision", "cancelled"} {
		t.Run(failure, func(t *testing.T) {
			p := post
			appended := false
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			x := PostExecutor{Lookup: func(context.Context, string, string, string) (EvaluatedDecision, bool, error) {
				if failure == "lookup" {
					return EvaluatedDecision{}, false, errors.New("unreadable")
				}
				if failure == "bad-decision" {
					return EvaluatedDecision{}, true, nil
				}
				return EvaluatedDecision{EventID: decisionID, Fingerprint: fp}, true, nil
			}, Append: func(context.Context, InputMismatch) error {
				if failure == "append" {
					return errors.New("unwritable")
				}
				appended = true
				return nil
			}}
			switch failure {
			case "missing":
				p.ToolInput = nil
			case "null":
				p.ToolInput = []byte("null")
			case "duplicate":
				p.ToolInput = []byte(`{"x":1,"x":2}`)
			case "depth":
				p.ToolInput = []byte(`{"x":` + strings.Repeat("[", 513) + "0" + strings.Repeat("]", 513) + "}")
			case "size":
				p.ToolInput = bytes.Repeat([]byte(" "), (8<<20)+1)
			case "cancelled":
				cancel()
			}
			if mismatch, err := x.Check(ctx, p); err == nil || mismatch || appended {
				t.Fatalf("fault not propagated: %v, %v, appended %v", mismatch, err, appended)
			}
		})
	}
}

// TestPostExecutionNonObjectInputAfterDecision covers a second hook that replaces the
// evaluated object with a JSON value that is not an object: the evaluated
// fingerprint exists and the executed input differs, so the tamper event is appended.
// Without a matching decision nothing is compared (guard-runtime.md §4 rule 7).
func TestPostExecutionNonObjectInputAfterDecision(t *testing.T) {
	pre, post := postFixture(t)
	fp, err := postFingerprint(pre)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{`"git diff"`, `["git","diff"]`, `7`, `true`} {
		for _, found := range []bool{true, false} {
			var appended []InputMismatch
			x := PostExecutor{
				Lookup: func(context.Context, string, string, string) (EvaluatedDecision, bool, error) {
					return EvaluatedDecision{EventID: decisionID, Fingerprint: fp}, found, nil
				},
				Append: func(_ context.Context, m InputMismatch) error {
					appended = append(appended, m)
					return nil
				},
			}
			p := post
			p.ToolInput = []byte(input)
			want := 0
			if found {
				want = 1
			}
			got, err := x.Check(t.Context(), p)
			if err != nil || got != found || len(appended) != want {
				t.Fatalf("input %s, decision found %v: Check = %v, %v; appended %d", input, found, got, err, len(appended))
			}
			if found && (appended[0].ExecutedFingerprint == fp || !validFingerprint(appended[0].ExecutedFingerprint)) {
				t.Fatalf("input %s: executed fingerprint %q", input, appended[0].ExecutedFingerprint)
			}
		}
	}
}

// TestPostExecutionFingerprintCorpus compares postFingerprint with the fingerprint that each
// client's adapter gives the pre-execution call, over the payload corpora: every tool kind and
// the bindings the adapters normalise (working directory, repository remote, MCP tool names).
// An unchanged input that hashed differently here would be reported as tampering.
func TestPostExecutionFingerprintCorpus(t *testing.T) {
	kinds := map[string]map[string]bool{}
	hookEnv := action.Env{OS: "linux", Home: "/home/alice", Mode: "interactive", ModeSource: "default", Time: &schema.ActionTime{Local: "2026-11-25T12:00:00", Weekday: "wed"}}
	for client, event := range map[string]string{"claude-code": "PreToolUse", "codex": "PreToolUse", "cursor": "preToolUse"} {
		kinds[client] = map[string]bool{}
		files, err := filepath.Glob(filepath.Join("../../../testdata/fixtures/hook-payloads", client, event, "*.json"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s corpus: %d files, %v", client, len(files), err)
		}
		for _, file := range files {
			t.Run(client+"/"+filepath.Base(file), func(t *testing.T) {
				raw, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				var payload struct {
					Input json.RawMessage `json:"tool_input"`
				}
				if err := json.Unmarshal(raw, &payload); err != nil {
					t.Fatal(err)
				}
				p, err := decodePayload(t.Context(), Invocation{Client: client, Event: event, Home: t.TempDir()}, raw)
				if err != nil {
					t.Fatal(err)
				}
				a, err := p.action(hookEnv)
				if err != nil {
					t.Fatal(err)
				}
				kinds[client][a.Kind] = true
				got, err := postFingerprint(PostExecution{
					Client: a.Client, NativeTool: a.NativeTool, Kind: a.Kind, CWD: a.CWD,
					RepoRemote: a.Repo.Remote, SessionMode: a.Session.Mode, ToolInput: payload.Input,
				})
				if err != nil || got != a.Fingerprint {
					t.Fatalf("kind %s: fingerprint = %s, %v; want %s", a.Kind, got, err, a.Fingerprint)
				}
			})
		}
		if len(kinds[client]) < 3 {
			t.Errorf("%s corpus covers only the kinds %v", client, kinds[client])
		}
	}
}

// TestPostExecutionAdapterFaults covers the adapters of the check: an absent one is an error
// where it is needed, and a context cancelled while the lookup runs ends the check before the
// append, so the caller never reads an unassessed call as unchanged.
func TestPostExecutionAdapterFaults(t *testing.T) {
	pre, post := postFixture(t)
	fp, err := postFingerprint(pre)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cancelInLookup := false
	appended := 0
	x := PostExecutor{
		Lookup: func(context.Context, string, string, string) (EvaluatedDecision, bool, error) {
			if cancelInLookup {
				cancel()
			}
			return EvaluatedDecision{EventID: decisionID, Fingerprint: fp}, true, nil
		},
		Append: func(context.Context, InputMismatch) error { appended++; return nil },
	}
	for name, x := range map[string]PostExecutor{"no lookup": {Append: x.Append}, "no append": {Lookup: x.Lookup}} {
		if got, err := x.Check(t.Context(), post); err == nil || got {
			t.Errorf("%s: Check = %v, %v; want an error", name, got, err)
		}
	}
	cancelInLookup = true
	if got, err := x.Check(ctx, post); !errors.Is(err, context.Canceled) || got || appended != 0 {
		t.Errorf("cancelled during the lookup: Check = %v, %v; appended %d", got, err, appended)
	}
}

// TestPostExecutionRepeatedEvent pins the delivery of a post-execution event that the client
// sends twice, or again after a failed append: every delivery is compared and logged on its own.
// The check keeps no state, so a repeat is a second record of the same call, never a lost one.
func TestPostExecutionRepeatedEvent(t *testing.T) {
	pre, post := postFixture(t)
	fp, err := postFingerprint(pre)
	if err != nil {
		t.Fatal(err)
	}
	failing := true
	var appended []InputMismatch
	x := PostExecutor{
		Lookup: func(context.Context, string, string, string) (EvaluatedDecision, bool, error) {
			return EvaluatedDecision{EventID: decisionID, Fingerprint: fp}, true, nil
		},
		Append: func(_ context.Context, m InputMismatch) error {
			if failing {
				return errors.New("unwritable")
			}
			appended = append(appended, m)
			return nil
		},
	}
	if got, err := x.Check(t.Context(), post); err == nil || got {
		t.Fatalf("failed append: Check = %v, %v; want an error", got, err)
	}
	failing = false
	for range 2 {
		if got, err := x.Check(t.Context(), post); err != nil || !got {
			t.Fatalf("Check = %v, %v; want a mismatch", got, err)
		}
	}
	if len(appended) != 2 || cmp.Diff(appended[0], appended[1]) != "" {
		t.Fatalf("appended = %+v; want the same mismatch twice", appended)
	}
}

// TestPostEventInvalidInputIsRecorded runs the hook pipeline, not PostExecutor: after a decision,
// an executed input that no longer describes a valid call is not compared, but it is never
// passed over as unchanged either. The log gets the error, and the client sees nothing.
func TestPostEventInvalidInputIsRecorded(t *testing.T) {
	for _, call := range toolCalls(t.TempDir()) {
		// The names become part of the home directory's path, where a brace makes the policy invalid.
		for name, input := range map[string]string{
			"null": `null`, "string": `"git diff"`, "array": `["git","diff"]`, "number": `7`,
			"no command": `{}`, "duplicate member": `{"command":"a","command":"b"}`,
		} {
			t.Run(call.client+"/"+name, func(t *testing.T) {
				c := newPostCalls(t)
				c.deliver(call.client, call.event(call.pre, nil))
				if n := len(c.records("guard.decision")); n != 1 {
					t.Fatalf("%d decisions, want 1", n)
				}
				out := c.deliver(call.client, call.event(call.post, map[string]any{"tool_input": json.RawMessage(input)}))
				if out.code != 0 || out.stdout != "" || out.stderr != "" {
					t.Fatalf("post-execution event changed client behaviour: %+v", out)
				}
				errs := c.records("guard.error")
				if len(errs) != 1 {
					t.Fatalf("%d error records, want 1", len(errs))
				}
				if diff := cmp.Diff(any(map[string]any{"code": "hook.input_invalid"}), errs[0]["error"]); diff != "" {
					t.Errorf("error (-want +got):\n%s", diff)
				}
			})
		}
	}
}
