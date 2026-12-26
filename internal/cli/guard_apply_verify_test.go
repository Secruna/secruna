// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/guard/doctor"
)

// TestGuardApplyRecordsFailedRoundTrip: §11.1 step 10 through the command. The binary of this test is not named
// secruna, so doctor finds no Guard registration: the apply stands and exits 0, the manifest records
// round_trip_failed, the output names the remedy, and the verification logs no guard.error.
func TestGuardApplyRecordsFailedRoundTrip(t *testing.T) {
	dir, _ := guardHome(t, "observe", "2.1.327")
	home := filepath.Join(dir, "home", ".secruna")
	code, out, errs := guardApply(t, "--client", "claude-code")
	if code != cli.ExitOK || errs != "" {
		t.Fatalf("exit %d; stderr:\n%s", code, errs)
	}
	if v := appliedVerification(t, home); v.Status != "round_trip_failed" || len(v.Notes) == 0 {
		t.Errorf("verification %+v, want round_trip_failed with notes", v)
	}
	if !strings.Contains(out, "warning: claude-code: verification round_trip_failed: ") || !strings.Contains(out, "re-run secruna guard apply") {
		t.Errorf("output lacks the warning with its remedy:\n%s", out)
	}
	if log := events(t, home); strings.Contains(log, `"type":"guard.error"`) {
		t.Errorf("the verification logged an error:\n%s", log)
	}
}

// TestGuardApplyVerifiesRealBinary: with the built binary registered, the live round trip of each mode is ok. The
// clock stands still, so the time limit of the round trip does not depend on the load of the machine.
func TestGuardApplyVerifiesRealBinary(t *testing.T) {
	bin := buildBinary(t)
	for _, mode := range []string{"observe", "enforce"} {
		t.Run(mode, func(t *testing.T) {
			dir, _ := guardHome(t, mode, "2.1.327")
			home := filepath.Join(dir, "home", ".secruna")
			start := time.Now()
			res, err := cli.ApplyBinary(t.Context(), home, bin, "2.1.327", func() time.Time { return start })
			if err != nil {
				t.Fatal(err)
			}
			if v := appliedVerification(t, home); v.Status != "ok" || strings.Contains(res.Output, "warning: ") {
				t.Errorf("verification %+v, want ok; output:\n%s", v, res.Output)
			}
		})
	}
}

func appliedVerification(t *testing.T, home string) apply.Verification {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(home, "state", "applied.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m apply.Manifest
	if err := json.Unmarshal(data, &m); err != nil || len(m.Installs) != 1 {
		t.Fatalf("manifest: %v, %d installs", err, len(m.Installs))
	}
	return m.Installs[0].Verification
}

// TestVerificationOf maps the doctor lines to the status of the manifest; only a complete set of passing checks
// is ok, and a check that is missing, failed or not assessed never is.
func TestVerificationOf(t *testing.T) {
	checks := []string{doctor.CheckHome, doctor.CheckBinary, doctor.CheckRegistration, doctor.CheckManaged, doctor.CheckRoundTrip, doctor.CheckFailurePath}
	lines := func(change map[string]doctor.Result) []doctor.Line {
		out := []doctor.Line{{Client: "all", Check: doctor.CheckPolicy, Result: doctor.Result{Status: doctor.StatusFail, Detail: "not assessed"}}}
		for _, c := range checks {
			r, ok := change[c]
			if !ok {
				r = doctor.Result{Status: doctor.StatusOK}
			}
			out = append(out, doctor.Line{Client: "claude-code", Check: c, Result: r})
		}
		return out
	}
	managed := func(status, detail string) map[string]doctor.Result {
		return map[string]doctor.Result{doctor.CheckManaged: {Status: status, Detail: detail, Remedy: "the remedy"}}
	}
	type row struct {
		name  string
		lines []doctor.Line
		want  string
	}
	rows := []row{
		{"all ok", lines(nil), "ok"},
		{"no lines", nil, "not_verifiable"},
		{"another client", []doctor.Line{{Client: "codex", Check: doctor.CheckRoundTrip, Result: doctor.Result{Status: doctor.StatusOK}}}, "not_verifiable"},
		{"discarded", lines(managed(doctor.StatusFail, "V1: "+apply.GapDiscarded)), "managed_precedence_discards"},
		{"managed hooks only", lines(managed(doctor.StatusFail, "V2: "+apply.GapManagedHooksOnly)), "managed_hooks_only_blocks"},
		{"hooks disabled", lines(managed(doctor.StatusFail, "V3: "+apply.GapHooksDisabled)), "managed_hooks_only_blocks"},
		{"trust pending", lines(managed(doctor.StatusWarn, "V9: "+apply.GapTrustPending)), "trust_pending"},
		{"managed not assessed", lines(managed(doctor.StatusFail, "managed settings not assessed")), "not_verifiable"},
		{"unknown status", lines(managed("maybe", "")), "not_verifiable"},
		{"script instead of the binary", lines(map[string]doctor.Result{doctor.CheckBinary: {Status: doctor.StatusWarn, Detail: "a script"}}), "ok"},
	}
	for _, c := range checks {
		if c != doctor.CheckManaged {
			rows = append(rows, row{c + " failed", lines(map[string]doctor.Result{c: {Status: doctor.StatusFail, Detail: "broken", Remedy: "the remedy"}}), "round_trip_failed"})
		}
		rows = append(rows, row{c + " missing", slices.DeleteFunc(lines(nil), func(l doctor.Line) bool { return l.Check == c }), "not_verifiable"})
	}
	for _, r := range rows {
		v := cli.VerificationOf("claude-code", r.lines)
		if v.Status != r.want || r.want != "ok" && len(v.Notes) == 0 {
			t.Errorf("%s: %+v, want %s", r.name, v, r.want)
		}
	}
	long := cli.VerificationOf("claude-code", lines(managed(doctor.StatusFail, strings.Repeat("é", 600))))
	if n := len([]rune(long.Notes[0])); n > 512 {
		t.Errorf("a note of %d characters, the schema allows 512", n)
	}
	if v := cli.VerificationOf("claude-code", lines(managed(doctor.StatusFail, "V1: "+apply.GapDiscarded))); !strings.Contains(v.Notes[0], "the remedy") {
		t.Errorf("notes %q lack the remedy", v.Notes)
	}
}
