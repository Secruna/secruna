// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"encoding/json"
	"testing"

	"github.com/secruna/secruna/pkg/schema"

	"github.com/google/go-cmp/cmp"
)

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
