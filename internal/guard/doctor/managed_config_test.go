// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package doctor

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestDoctorManagedConfigLine: the managed configuration check adds one line when a source exists; an untrusted
// source fails and names managed_config_untrusted; no source adds no line; an unknown status is not a pass.
func TestDoctorManagedConfigLine(t *testing.T) {
	for _, tc := range []struct {
		name    string
		result  Result
		present bool
		want    string // the status of the managed_config line, "" for none
	}{
		{"untrusted", Result{Status: StatusFail, Detail: "managed_config_untrusted: /etc/secruna/managed.json", Remedy: "ask your IT department"}, true, StatusFail},
		{"trusted", Result{Status: StatusOK, Detail: "/etc/secruna/managed.json"}, true, StatusOK},
		{"unknown status", Result{Status: "maybe"}, true, StatusFail},
		{"absent", Result{}, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var emitted []string
			ok := func(context.Context, Install) Result { return Result{Status: StatusOK} }
			lines := Run(t.Context(), Options{
				Home: t.TempDir(), Now: time.Now, Version: ok, Managed: ok,
				Policy:        func(context.Context) Result { return Result{Status: StatusOK} },
				ManagedConfig: func(context.Context) (Result, bool) { return tc.result, tc.present },
				Emit:          func(_ context.Context, code string) error { emitted = append(emitted, code); return nil },
			})
			got := statusOf(lines, CheckManagedConfig)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("line without a source: %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Status != tc.want || got[0].Client != "all" {
				t.Fatalf("managed_config lines %+v, want one with %s", got, tc.want)
			}
			if tc.want == StatusFail && !strings.Contains(strings.Join(emitted, ","), "doctor."+CheckManagedConfig) {
				t.Errorf("no guard.error for the failing check: %v", emitted)
			}
			if tc.name == "untrusted" && !strings.Contains(Render(lines), "managed_config_untrusted") {
				t.Errorf("render does not name managed_config_untrusted:\n%s", Render(lines))
			}
		})
	}
}
