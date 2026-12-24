// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package doctor

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
)

// TestMaintenanceOverdue: the hook skips its maintenance silently while another process holds the lock, so
// doctor warns when decisions went on for a whole interval after it was due. One missed run, an idle device
// and records of other commands are no finding.
func TestMaintenanceOverdue(t *testing.T) {
	last := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	type rec struct {
		after time.Duration
		typ   string
	}
	decided := func(after ...time.Duration) (out []rec) {
		for _, a := range after {
			out = append(out, rec{a, "guard.decision"})
		}
		return out
	}
	state := func(at time.Time) string { return fmt.Sprintf(`{"last_check_at":%q}`, at.Format(time.RFC3339Nano)) }
	for name, tc := range map[string]struct {
		state   string
		records []rec
		want    string
	}{
		"in time":                {state(last), decided(time.Minute, 9*time.Minute), StatusOK},
		"idle then one call":     {state(last), decided(time.Minute, 10*time.Hour), StatusOK},
		"one missed run":         {state(last), decided(11*time.Minute, 12*time.Minute), StatusOK},
		"calls without a check":  {state(last), decided(11*time.Minute, 21*time.Minute), StatusWarn},
		"other records":          {state(last), []rec{{11 * time.Minute, "guard.applied"}, {5 * time.Hour, "guard.paused"}}, StatusOK},
		"new install":            {"", decided(0, time.Minute), StatusOK},
		"never ran":              {"", decided(0, 10*time.Minute), StatusWarn},
		"unreadable state":       {"{", decided(0), StatusWarn},
		"last check in future":   {state(last.Add(100 * time.Hour)), decided(0), StatusWarn},
		"no records, no state":   {"", nil, StatusOK},
		"no time in the state":   {"{}", decided(0, 10*time.Minute), StatusWarn},
		"unparsable log refused": {state(last), []rec{{0, ""}}, StatusWarn},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			if tc.state != "" {
				write(t, filepath.Join(home, "state", "tamper.json"), []byte(tc.state))
			}
			var log strings.Builder
			for i, r := range tc.records {
				if r.typ == "" {
					log.WriteString("not a record\n")
					continue
				}
				fmt.Fprintf(&log, `{"seq":%d,"hash":"sha256:00","type":%q,"ts":%q}`+"\n", i+1, r.typ, last.Add(r.after).Format(time.RFC3339Nano))
			}
			if tc.records != nil {
				write(t, filepath.Join(home, "events", "2026-12-01.jsonl"), []byte(log.String()))
			}
			got := checkMaintenance(t.Context(), home, last.Add(24*time.Hour))
			if got.Status != tc.want || (got.Status != StatusOK) != (got.Remedy != "") {
				t.Errorf("got %+v, want %s", got, tc.want)
			}
		})
	}
}

// TestDoctorMaintenanceLockHeld: a process that never releases the maintenance lock is shown, and only warns.
func TestDoctorMaintenanceLockHeld(t *testing.T) {
	f := install(t, "claude-code", "observe", secrunaBinary(t))
	lock, err := fslock.Acquire(t.Context(), filepath.Join(f.home, "state", "maintenance.lock"), fslock.Options{Budget: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Release() }()
	lines, _ := runDoctorTimed(t, f.home)
	got := statusOf(lines, CheckMaintenance)
	if len(got) != 1 || got[0].Status != StatusWarn || !strings.Contains(got[0].Detail, "lock") || got[0].Remedy == "" {
		t.Fatalf("held maintenance lock: %+v", got)
	}
}
