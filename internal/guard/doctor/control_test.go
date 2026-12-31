// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package doctor

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// The Control check carries the device status block (enrolment, sync, scan upload, FR-4.20); Render prints it
// indented under the check line, also when the check fails, and replaces control characters in it.
func TestRenderControlBlock(t *testing.T) {
	lines := []Line{{Client: "all", Check: CheckControl, Result: Result{
		Status: StatusFail, Detail: "Control did not answer", Remedy: "check the network",
		Block: []string{"device        laptop-a", "scan upload   off (your setting)\x1b[2J"},
	}}}
	want := "fail  all          control         Control did not answer\n" +
		"      remedy: check the network\n" +
		"      device        laptop-a\n" +
		"      scan upload   off (your setting)?[2J\n"
	if diff := cmp.Diff(want, Render(lines)); diff != "" {
		t.Fatalf("(-want +got):\n%s", diff)
	}
}

// Check 9 (guard-runtime §13.2): on an enrolled device doctor reports the caller's Control probe as one line "all
// control"; a failing probe fails doctor with its remedy and emits doctor.control; a probe the caller did not supply
// fails as not assessed; a device that is not enrolled has no check 9 line.
func TestCheck9Control(t *testing.T) {
	ok := Result{Status: StatusOK, Detail: "healthz 200; membership 200; clock offset 0 s"}
	down := Result{Status: StatusFail, Detail: "Control did not answer GET /healthz within 3 s", Remedy: "check the network and the Control URL"}
	for _, tc := range []struct {
		name     string
		enrolled bool
		probe    func(context.Context) Result
		want     *Result // nil: no line
	}{
		{name: "not enrolled", probe: func(context.Context) Result { return down }, want: nil},
		{name: "enrolled, Control up", enrolled: true, probe: func(context.Context) Result { return ok }, want: &ok},
		{name: "enrolled, Control down", enrolled: true, probe: func(context.Context) Result { return down }, want: &down},
		{name: "enrolled, no probe", enrolled: true, want: &Result{Status: StatusFail, Detail: "not assessed", Remedy: "report this as a bug"}},
		{name: "enrolled, unknown status", enrolled: true, probe: func(context.Context) Result { return Result{Status: "maybe"} }, want: &Result{Status: StatusFail}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := privateDir(t)
			if tc.enrolled {
				write(t, filepath.Join(home, "control", "device.json"), []byte(`{"schema":"secruna.device/v1"}`))
			}
			var emitted []string
			lines := Run(t.Context(), Options{
				Home: home, Now: func() time.Time { return time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC) },
				Control: tc.probe,
				Emit:    func(_ context.Context, code string) error { emitted = append(emitted, code); return nil },
			})
			var got []Line
			for _, l := range lines {
				if l.Check == CheckControl {
					got = append(got, l)
				}
			}
			if tc.want == nil {
				if len(got) != 0 || slices.Contains(emitted, "doctor."+CheckControl) {
					t.Fatalf("check 9 on a device that is not enrolled: %v, emitted %v", got, emitted)
				}
				return
			}
			if diff := cmp.Diff([]Line{{Client: "all", Check: CheckControl, Result: *tc.want}}, got); diff != "" {
				t.Fatalf("check 9 (-want +got): %s", diff)
			}
			if failing := tc.want.Status == StatusFail; slices.Contains(emitted, "doctor."+CheckControl) != failing || Failed(got) != failing {
				t.Errorf("emitted %v, failed %v; want doctor.control and exit 1 only when check 9 fails", emitted, Failed(got))
			}
			if tc.want.Remedy != "" && !strings.Contains(Render(got), "remedy: "+tc.want.Remedy) {
				t.Errorf("render has no remedy:\n%s", Render(got))
			}
		})
	}
}

// A control/device.json that cannot be examined is treated as enrolled: check 9 runs rather than being left out.
func TestCheck9UnreadableEnrolment(t *testing.T) {
	home := privateDir(t)
	if err := os.MkdirAll(filepath.Join(home, "control", "device.json"), 0o700); err != nil { // a directory
		t.Fatal(err)
	}
	lines := Run(t.Context(), Options{Home: home})
	if !slices.ContainsFunc(lines, func(l Line) bool { return l.Check == CheckControl && l.Status == StatusFail }) {
		t.Fatalf("no failing check 9 line:\n%s", Render(lines))
	}
}
