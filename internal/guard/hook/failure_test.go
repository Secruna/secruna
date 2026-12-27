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

// runHere runs one unattended PreToolUse call of f in this process, with a fixed clock.
func (f *faultInstall) runHere(stdin []byte) answer {
	f.t.Helper()
	ids := 0
	in := pipelineInputs{
		env: func(name string) string {
			return map[string]string{"SECRUNA_HOME": f.home, "SECRUNA_UNATTENDED": "1"}[name]
		},
		version: "0.0.0-test",
		now:     func() time.Time { return time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC) },
		newID:   func() string { ids++; return fmt.Sprintf("evt_%026d", ids) },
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

// TestFaultObserveUnattendedEarlyFailures is guard-runtime §9.1 for the failures before a policy
// or an action is usable: an unattended call that observe lets through never leaves the log
// silent. With an action the record is a guard.decision with would.decision "blocked"; without
// one the event schema has no decision to write, and a guard.error names the failure. In enforce
// the call is blocked and neither is added.
func TestFaultObserveUnattendedEarlyFailures(t *testing.T) {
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
		for _, mode := range []string{"observe", "enforce"} {
			t.Run(string(tc.kind)+"/"+mode, func(t *testing.T) {
				f := newFaultInstall(t, "", mode, "unattended", "")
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
				case mode == "enforce":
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
// budget, so the deadline record cannot be written. The drop is counted in
// state/log-failures.json for guard status, and the answer stays fail_open.
func TestFaultDroppedDeadlineRecordIsCounted(t *testing.T) {
	f := newFaultInstall(t, pipelineBinary(t, "testkeys"), "observe", "unattended", "")
	f.hold(filepath.Join("events", ".lock"))
	if diff := cmp.Diff(faultAnswer{}, f.run(string(FailureDeadlineExceeded), f.payload(probeCommand))); diff != "" {
		t.Fatalf("observe must fail open at the deadline (-want +got):\n%s", diff)
	}
	if recs := f.records("guard.decision"); len(recs) != 0 {
		t.Fatalf("a record was written through a held lock: %v", recs)
	}
	countedLogFailures(t, f)
}

// TestFaultObserveUnattendedDeadlineRecordsWould is guard-runtime §9.1 (observe wins over the
// unattended fail-closed reading of FR-3.21) for the failure kind the watchdog answers: an
// evaluation that never returns in an unattended session under an observe policy is answered
// fail_open by the watchdog, and the hook still records what it would have done, a schema-valid
// guard.decision with would.decision "blocked", resolution internal_error and failure.kind
// deadline_exceeded. The fault is injected through SECRUNA_TEST_FAULT (build tag testkeys).
func TestFaultObserveUnattendedDeadlineRecordsWould(t *testing.T) {
	f := newFaultInstall(t, pipelineBinary(t, "testkeys"), "observe", "unattended", "")
	if diff := cmp.Diff(faultAnswer{}, f.run(string(FailureDeadlineExceeded), f.payload(probeCommand))); diff != "" {
		t.Fatalf("observe must fail open at the deadline (-want +got):\n%s", diff)
	}
	recs := f.records("guard.decision")
	if len(recs) != 1 {
		t.Fatalf("want one failure decision, got %v", recs)
	}
	rec := recs[0]
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(schema.EventV1, raw); err != nil {
		t.Fatalf("the failure decision does not validate: %v", err)
	}
	would, _ := rec["would"].(map[string]any)
	failure, _ := rec["failure"].(map[string]any)
	if rec["resolution"] != "internal_error" || rec["enforced"] != false || rec["mode"] != "observe" ||
		rec["session_mode"] != "unattended" || would["decision"] != "blocked" || failure["kind"] != string(FailureDeadlineExceeded) {
		t.Fatalf("missing observe deadline evidence: %v", rec)
	}
	if id, _ := rec["rule_id"].(string); id == "" {
		t.Fatalf("the failure decision names no rule: %v", rec)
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
