// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/adapters/cursor"

	"github.com/google/go-cmp/cmp"
)

// Every client's log step is charged to step 10 and not to the answer (step 11), and a replayed
// answer spends its time in the local state (step 5).
func TestPipelineStepBoundariesPerClient(t *testing.T) {
	// Every reading of the clock of the step timings is one millisecond after the last one, so
	// a step has time exactly when the pipeline marks it.
	ticking := func() *stepTimes {
		clock := recordTime()
		return &stepTimes{last: clock, now: func() time.Time { clock = clock.Add(time.Millisecond); return clock }}
	}
	claude := func(event string, calls int) func(*testing.T) answer {
		return func(t *testing.T) answer {
			home, n := pipelineHome(t), 0
			raw := string(nativePipelinePayload(t, []byte(`{"session_id":"acme","tool_name":"Bash","tool_input":{"command":"true"},"tool_use_id":"call-1","duration_ms":37}`)))
			var got answer
			for range calls {
				got = runPipeline(t.Context(), Invocation{Client: "claude-code", Event: event, Home: home}, strings.NewReader(raw), pipelineInputs{
					env: func(string) string { return "" }, version: "0.0.0-test", now: recordTime, timings: ticking(),
					newID: func() string { n++; return fmt.Sprintf("evt_%026d", n) },
				})
			}
			return got
		}
	}
	for _, tc := range []struct {
		name string
		run  func(*testing.T) answer
		want []int
	}{
		{"claude decision", claude("PreToolUse", 1), []int{2, 3, 4, 5, 6, 7, 8, 9, 10}},
		{"claude replay", claude("PreToolUse", 2), []int{2, 3, 4, 5}},
		{"claude outcome", claude("PostToolUse", 1), []int{2, 3, 4, 5, 6, 7, 10}},
		{"cursor decision", func(t *testing.T) answer {
			return newCursorCall(t).run(cursor.EventPreToolUse, func(in *pipelineInputs) { in.timings = ticking() })
		}, []int{2, 3, 4, 5, 6, 7, 8, 9, 10}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.run(t)
			if got.kind != "" || got.timings == nil {
				t.Fatalf("answer %+v", got)
			}
			var charged []int
			for n, ms := range got.timings.ms[:11] {
				if ms > 0 {
					charged = append(charged, n)
				}
			}
			if diff := cmp.Diff(tc.want, charged); diff != "" {
				t.Errorf("steps with time (-want +got): %s", diff)
			}
		})
	}
}

// Only a build with the tag benchsteps collects step timings; the marks of any other build do
// nothing.
func TestStepTimesOffWithoutTheTag(t *testing.T) {
	steps := newStepTimes()
	if steps != nil {
		t.Fatal("a build without the tag benchsteps collects step timings")
	}
	steps.mark(0)
	if got := newCursorCall(t).run(cursor.EventPreToolUse, nil); got.timings != nil {
		t.Error("the answer of a build without the tag carries step timings")
	}
}
