// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/adapters/cursor"
	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/schema"

	"github.com/google/go-cmp/cmp"
)

// runHere runs one PreToolUse call of f in this process, in f's session and with a fixed clock.
func (f *faultInstall) runHere(stdin []byte) answer {
	f.t.Helper()
	return f.runKnown(stdin, nil)
}

// runKnown is runHere with the failure state that the watchdog of the process would read.
func (f *faultInstall) runKnown(stdin []byte, known *failures) answer {
	f.t.Helper()
	env := map[string]string{"SECRUNA_HOME": f.home}
	if f.session == "unattended" {
		env["SECRUNA_UNATTENDED"] = "1"
	}
	ids := 0
	in := pipelineInputs{
		failures: known,
		env:      func(name string) string { return env[name] },
		version:  "0.0.0-test",
		now:      func() time.Time { return time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC) },
		newID:    func() string { ids++; return fmt.Sprintf("evt_%026d", ids) },
	}
	return runPipeline(f.t.Context(), Invocation{Client: "claude-code", Event: "PreToolUse", Home: f.home}, bytes.NewReader(stdin), in)
}

// hold takes the lock file name of f's home until the test ends.
func (f *faultInstall) hold(name string) {
	f.t.Helper()
	path := filepath.Join(f.home, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		f.t.Fatal(err)
	}
	lock, err := fslock.Acquire(f.t.Context(), path, fslock.Options{})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() {
		if err := lock.Release(); err != nil {
			f.t.Error(err)
		}
	})
}

// bothSessions are the session modes in which a failure that observe lets through is recorded.
func bothSessions() []string { return []string{"interactive", "unattended"} }

// TestFaultObserveEarlyFailures is guard-runtime §9.1 for the failures before a policy or an
// action is usable: a call that observe lets through never leaves the log silent, in an
// interactive session as in an unattended one. With an action the record is a guard.decision with would.decision "blocked"; without
// one the event schema has no decision to write, and a guard.error names the failure. In enforce
// the call is blocked and neither is added.
func TestFaultObserveEarlyFailures(t *testing.T) {
	for _, tc := range []struct {
		kind     FailureKind
		decision bool // the action is known
		stdin    func(f *faultInstall) []byte
	}{
		{FailurePolicyMissing, true, func(f *faultInstall) []byte {
			if err := os.Remove(filepath.Join(f.home, "policy.yaml")); err != nil {
				f.t.Fatal(err)
			}
			return f.payload(probeCommand)
		}},
		{FailurePolicyInvalid, true, func(f *faultInstall) []byte {
			f.write("policy.yaml", []byte(invalidPolicy))
			return f.payload(probeCommand)
		}},
		{FailureInputInvalid, false, func(*faultInstall) []byte { return []byte(`{"session_id":"acme-session","tool_name":`) }},
		{FailureInputTooLarge, false, func(f *faultInstall) []byte { return f.payload(strings.Repeat("a", 9<<20)) }},
		{FailureStateUnreadable, false, func(f *faultInstall) []byte {
			f.hold(filepath.Join("state", "dedup", f.nextDedupKey()+".lock"))
			return f.payload(probeCommand)
		}},
	} {
		for _, col := range []faultColumn{
			{mode: "observe", session: "interactive"},
			{mode: "observe", session: "unattended"},
			{mode: "enforce", session: "interactive"},
			{mode: "enforce", session: "unattended"},
		} {
			t.Run(string(tc.kind)+"/"+col.mode+"/"+col.session, func(t *testing.T) {
				f := newFaultInstall(t, "", col.mode, col.session, "")
				if got := f.runHere(tc.stdin(f)); got.kind != tc.kind {
					t.Fatalf("failure kind %q, want %q", got.kind, tc.kind)
				}
				records := pipelineRecords(t, f.home)
				var decisions, hookErrors int
				for _, rec := range records {
					raw, err := json.Marshal(rec)
					if err != nil {
						t.Fatal(err)
					}
					for _, problem := range recordProblems([][]byte{raw}) {
						t.Error(problem)
					}
					would, _ := rec["would"].(map[string]any)
					failure, _ := rec["failure"].(map[string]any)
					if would["decision"] == "blocked" && failure["kind"] == string(tc.kind) && rec["enforced"] == false {
						decisions++
					}
					if e, _ := rec["error"].(map[string]any); e["code"] == "hook."+string(tc.kind) {
						hookErrors++
					}
				}
				wantDecisions, wantErrors := 0, 0
				switch {
				case col.mode == "enforce":
				case tc.decision:
					wantDecisions = 1
				default:
					wantErrors = 1
				}
				if decisions != wantDecisions || hookErrors != wantErrors {
					t.Fatalf("%d observe decisions and %d hook errors, want %d and %d: %v", decisions, hookErrors, wantDecisions, wantErrors, records)
				}
			})
		}
	}
}

// TestFaultDroppedDeadlineRecordIsCounted: another writer holds the event log past the record
// budget and the record cannot wait in events/pending, so the deadline record is lost. The drop is counted in
// state/log-failures.json for guard status, and the answer stays fail_open.
func TestFaultDroppedDeadlineRecordIsCounted(t *testing.T) {
	f := newFaultInstall(t, pipelineBinary(t, "testkeys"), "observe", "unattended", "")
	f.hold(filepath.Join("events", ".lock"))
	f.write(filepath.Join("events", "pending"), nil)
	if diff := cmp.Diff(faultAnswer{}, f.run(string(FailureDeadlineExceeded), f.payload(probeCommand))); diff != "" {
		t.Fatalf("observe must fail open at the deadline (-want +got):\n%s", diff)
	}
	if recs := f.records("guard.decision"); len(recs) != 0 {
		t.Fatalf("a record was written through a held lock: %v", recs)
	}
	countedLogFailures(t, f)
}

// TestFaultObserveDeadlineRecordsWould is guard-runtime §9.1 (observe wins over the unattended
// fail-closed reading of FR-3.21) for the failure kind the watchdog answers: an evaluation that
// never returns under an observe policy is answered fail_open by the watchdog, and the hook still
// records what it would have done, a schema-valid guard.decision with would.decision "blocked",
// resolution internal_error and failure.kind deadline_exceeded. The fault is injected through
// SECRUNA_TEST_FAULT (build tag testkeys).
func TestFaultObserveDeadlineRecordsWould(t *testing.T) {
	bin := pipelineBinary(t, "testkeys")
	for _, session := range bothSessions() {
		t.Run(session, func(t *testing.T) {
			f := newFaultInstall(t, bin, "observe", session, "")
			if diff := cmp.Diff(faultAnswer{}, f.run(string(FailureDeadlineExceeded), f.payload(probeCommand))); diff != "" {
				t.Fatalf("observe must fail open at the deadline (-want +got):\n%s", diff)
			}
			f.wantFailureDecisions(FailureDeadlineExceeded)
		})
	}
}

// TestDeadlineRecordBeforePolicy: the deadline can pass while the policy is still being loaded (a
// cold cache on a slow machine). The call is known by then, so the watchdog has a record to write,
// unless the pipeline has logged the failure of the call: a call has one guard.decision (§8.3).
func TestDeadlineRecordBeforePolicy(t *testing.T) {
	for _, session := range bothSessions() {
		for _, logged := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/logged=%t", session, logged), func(t *testing.T) {
				f := newFaultInstall(t, "", "observe", session, "")
				f.write("policy.yaml", []byte(invalidPolicy)) // the pipeline ends in the policy look-up
				want := FailurePolicyInvalid
				var lock *fslock.Lock
				if !logged { // the log is not writable for the pipeline
					want = FailureDeadlineExceeded
					path := filepath.Join(f.home, "events", ".lock")
					if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
						t.Fatal(err)
					}
					f.write(filepath.Join("events", "pending"), nil) // no record can wait there
					var err error
					if lock, err = fslock.Acquire(t.Context(), path, fslock.Options{}); err != nil {
						t.Fatal(err)
					}
				}
				known := &failures{}
				got := f.runKnown(f.payload(probeCommand), known)
				if lock != nil {
					if err := lock.Release(); err != nil {
						t.Fatal(err)
					}
				}
				if got.kind != FailurePolicyInvalid {
					t.Fatalf("failure kind %q, want %q", got.kind, FailurePolicyInvalid)
				}
				record, _ := known.deadlineRecord(FailureDeadlineExceeded)
				if record == nil {
					t.Fatal("a deadline during the policy look-up has no record")
				}
				record(t.Context())
				f.wantFailureDecisions(want)
			})
		}
	}
}

// wantFailureDecisions requires one guard.decision in f's log for each of kinds, in order and no
// other: schema-valid, not enforced, and naming the failure and what enforce would have done.
func (f *faultInstall) wantFailureDecisions(kinds ...FailureKind) {
	f.t.Helper()
	var got []FailureKind
	for _, rec := range f.records("guard.decision") {
		raw, err := json.Marshal(rec)
		if err != nil {
			f.t.Fatal(err)
		}
		if err := schema.Validate(schema.EventV1, raw); err != nil {
			f.t.Fatalf("the failure decision does not validate: %v", err)
		}
		would, _ := rec["would"].(map[string]any)
		failure, _ := rec["failure"].(map[string]any)
		if rec["resolution"] != "internal_error" || rec["enforced"] != false || rec["mode"] != "observe" || rec["rule_id"] != internalErrorRuleID ||
			rec["session_mode"] != f.session || would["decision"] != "blocked" {
			f.t.Fatalf("missing observe failure evidence: %v", rec)
		}
		kind, _ := failure["kind"].(string)
		got = append(got, FailureKind(kind))
	}
	if diff := cmp.Diff(kinds, got); diff != "" {
		f.t.Fatalf("failure decisions (-want +got):\n%s", diff)
	}
}

// TestFaultEnforceUnattendedDeadlineRecordsNoWould is the control of the test above: in enforce
// the deadline fails closed, and no observe evidence is recorded (nothing "would" happen; it did).
func TestFaultEnforceUnattendedDeadlineRecordsNoWould(t *testing.T) {
	f := newFaultInstall(t, pipelineBinary(t, "testkeys"), "enforce", "unattended", "")
	got := f.run(string(FailureDeadlineExceeded), f.payload(probeCommand))
	if got.Code != exitFailClosed || got.Stdout != "" {
		t.Fatalf("enforce must fail closed at the deadline: %+v", got)
	}
	for _, rec := range f.records("guard.decision") {
		if rec["would"] != nil {
			t.Fatalf("enforce recorded observe evidence: %v", rec)
		}
	}
}

// TestDeadlineAfterDecisionLogged: a call has one guard.decision (guard-runtime §8.3). A deadline
// that fires after the pipeline appended the decision, but before its answer is out, finds the
// call recorded and adds no second record, and it counts no log failure.
func TestDeadlineAfterDecisionLogged(t *testing.T) {
	for _, tc := range []struct{ client, event, payload string }{
		{"claude-code", "PreToolUse", `{"session_id":"acme-session","cwd":%q,"permission_mode":"default","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"tool_use_id":"toolu_acme"}`},
		{"cursor", cursor.EventBeforeShell, `{"conversation_id":"acme-conversation","generation_id":"acme-generation","hook_event_name":"beforeShellExecution","cwd":%[1]q,"workspace_roots":[%[1]q],"command":"ls"}`},
	} {
		t.Run(tc.client, func(t *testing.T) {
			f := newFaultInstall(t, "", "observe", "unattended", "")
			known, ids := &failures{}, 0
			in := pipelineInputs{
				failures: known,
				env: func(name string) string {
					return map[string]string{"SECRUNA_HOME": f.home, "SECRUNA_UNATTENDED": "1"}[name]
				},
				version: "0.0.0-test",
				now:     func() time.Time { return time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC) },
				newID:   func() string { ids++; return fmt.Sprintf("evt_%026d", ids) },
			}
			got := runPipeline(t.Context(), Invocation{Client: tc.client, Event: tc.event, Home: f.home}, strings.NewReader(fmt.Sprintf(tc.payload, f.repo)), in)
			if got.kind != "" {
				t.Fatalf("the call failed: %q", got.kind)
			}
			record, gate := known.deadlineRecord(FailureDeadlineExceeded)
			if record == nil {
				t.Fatal("the pipeline published no deadline record")
			}
			recordWithin(record, gate, make(chan time.Time))
			decisions := f.records("guard.decision")
			if len(decisions) != 1 || decisions[0]["failure"] != nil {
				t.Fatalf("want only the decision of the call, got %v", decisions)
			}
			if _, err := os.Stat(filepath.Join(f.home, "state", "log-failures.json")); !os.IsNotExist(err) {
				t.Fatalf("a call that is in the log was counted as a log failure: %v", err)
			}
		})
	}
}
