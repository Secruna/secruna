// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// TestApproverEmergencyGolden compares, byte for byte, the hook's answer to an approver-routed Ask
// while the organisation's emergency switch is on: the emergency message of guard-runtime §3.2 in
// each client's deny shape, with the end of the suspension in HH:MM UTC. The guard.decision record
// carries the resolution of a block, none (§3.1), so it is not counted as unreachable approvers.
func TestApproverEmergencyGolden(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "emergency.golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Input    string `json:"input"`
		Stdout   string `json:"stdout"`
		Stderr   string `json:"stderr"`
		ExitCode int    `json:"exit_code"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) == 0 {
		t.Fatalf("golden file: %v", err)
	}
	until := time.Date(2026, 11, 22, 18, 31, 0, 0, time.UTC)
	for _, tc := range cases {
		t.Run(tc.Input, func(t *testing.T) {
			f := readHookIO(t, tc.Input)
			g := newGolden(goldenScript{state: "emergency", until: until})
			got, h := approverRun(t, approverPolicy(""), f.Client, f.Event, f.Stdin, nil, nil, g)
			want := hookIOAnswer{Stdout: tc.Stdout, Stderr: tc.Stderr, Code: tc.ExitCode}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("answer (-golden +hook):\n%s", diff)
			}
			if g.calls != 1 {
				t.Errorf("approver route asked %d times, want 1", g.calls)
			}
			decisions := 0
			for _, rec := range pipelineRecords(t, h.home) {
				if rec["type"] != "guard.decision" {
					continue
				}
				decisions++
				if rec["decision"] != "ask" || rec["enforced"] != true || rec["resolution"] != "none" {
					t.Errorf("decision record: decision %v, enforced %v, resolution %v; want ask, true, none", rec["decision"], rec["enforced"], rec["resolution"])
				}
			}
			if decisions != 1 {
				t.Errorf("%d guard.decision records, want 1", decisions)
			}
		})
	}
}
