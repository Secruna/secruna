// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/platform/fslock"
	guardevent "github.com/secruna/secruna/pkg/event"
)

// maintenanceInterval is how often the hook checks its registrations for tampering and prunes the log.
const maintenanceInterval = 10 * time.Minute

const maintenanceRemedy = "end any stuck secruna process, make one tool call in a client, then run secruna guard doctor again"

// checkMaintenance warns when the hook's maintenance does not run. A hook that finds the maintenance lock held
// skips the work without a record, so a lock that is never released shows only here. It is overdue when decisions
// went on for a whole interval after it was due: an idle device and one missed run are normal.
func checkMaintenance(ctx context.Context, home string, now time.Time) Result {
	warn := func(detail string) Result {
		return Result{Status: StatusWarn, Detail: detail, Remedy: maintenanceRemedy}
	}
	path := filepath.Join(home, "state", "maintenance.lock")
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) { // absent: nobody holds it, and doctor creates no file
		lock, err := fslock.Acquire(ctx, path, fslock.Options{Budget: lockBudget})
		if err != nil {
			return warn("the maintenance lock was not taken within 50 ms")
		}
		_ = lock.Release()
	}
	var state struct {
		LastCheck time.Time `json:"last_check_at"`
	}
	raw, err := os.ReadFile(filepath.Join(home, "state", "tamper.json")) //nolint:gosec // G304: a designed path.
	if err == nil {
		err = json.Unmarshal(raw, &state)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return warn("state/tamper.json is not readable; the last maintenance is not known")
	}
	last := state.LastCheck
	if last.After(now.Add(maintenanceInterval)) {
		return warn("the last maintenance lies in the future; the hook runs none until then")
	}
	records, err := eventlog.Read(ctx, home, 0, last)
	if err != nil {
		return warn("the event log is not readable; overdue maintenance is not assessed")
	}
	var first time.Time // of the decisions made when maintenance was due
	for _, r := range records {
		var rec struct {
			Type guardevent.Type `json:"type"`
		}
		if json.Unmarshal(r.Line, &rec) != nil || rec.Type != guardevent.TypeDecision || r.TS.Before(last.Add(maintenanceInterval)) {
			continue
		}
		if first.IsZero() {
			first = r.TS
		}
		if r.TS.Sub(first) >= maintenanceInterval {
			if last.IsZero() {
				return warn("the tamper check and log retention never ran, although hooks made decisions")
			}
			return warn("the tamper check and log retention are overdue; last run " + last.UTC().Format(time.RFC3339))
		}
	}
	return Result{Status: StatusOK, Detail: "no overdue tamper check or log retention"}
}
