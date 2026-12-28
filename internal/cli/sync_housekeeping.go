// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/guard/grants"
	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	// sessionRetention is how long the record of an interactive session is kept (guard-runtime §5 note 5).
	sessionRetention = 7 * 24 * time.Hour
	// maxSessionRecord is the size limit of a session record, the one the hook reads it with.
	maxSessionRecord = 4096
)

// syncHousekeeping is step 8 of guard-runtime §14.4. Every part runs, also after one that failed; it returns the
// names of the parts that failed, never a path or a file content.
func syncHousekeeping(ctx context.Context, home, version string, now func() time.Time) []string {
	var failed []string
	for _, part := range []struct {
		name string
		run  func() error
	}{
		{"event log retention", func() error {
			log, err := eventlog.Open(eventlog.Config{Home: home, ChainID: eventlog.HomeChainID(home), OS: runtime.GOOS, Version: version, Now: now, NewID: eventlog.NewEventID})
			if err != nil {
				return err
			}
			_, err = log.Prune(ctx)
			return err
		}},
		{"pending decisions and grants", func() error {
			return grants.Store{Home: home, Now: now, Log: grantEvents(home, version, now)}.Prune(ctx)
		}},
		{"session records", func() error { return pruneSessionRecords(ctx, home, now()) }},
		{"trusted repositories", func() error {
			_, err := state.TrustStore{Home: home, Now: now}.Prune(ctx)
			return err
		}},
		{"tamper check", func() error { return syncTamperCheck(ctx, home, version, now) }},
	} {
		if part.run() != nil {
			failed = append(failed, part.name)
		}
	}
	return failed
}

// syncTamperCheck is the tamper check of housekeeping (§10.4); its findings are logged by the check itself. A home
// where Guard is not installed has nothing to check.
func syncTamperCheck(ctx context.Context, home, version string, now func() time.Time) error {
	userHome, _ := os.UserHomeDir()
	_, err := selfprotect.Check(ctx, selfprotect.Options{
		Home: home, UserHome: userHome, Trigger: selfprotect.TriggerSync, Version: version, Now: now, NewID: eventlog.NewEventID,
		Settings: apply.TamperSettings(),
		Append: func(ctx context.Context, rec schema.Event) error {
			return appendGuardEvent(ctx, home, version, now, func(event.Envelope) (event.Record, error) { return rec, nil })
		},
	})
	if errors.Is(err, selfprotect.ErrNotInstalled) {
		return nil
	}
	return err
}

// pruneSessionRecords removes the records of Cursor conversations not written for sessionRetention that say the
// session is interactive, which is also what an absent record means to the hook. A record that says otherwise or
// cannot be read, and every marker of an unattended session, stays: a session never returns to interactive (SEC-28).
func pruneSessionRecords(ctx context.Context, home string, now time.Time) error {
	root, err := os.OpenRoot(filepath.Join(home, "state"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	dir, err := root.Open("sessions")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	entries, err := dir.ReadDir(-1)
	_ = dir.Close()
	var failed error
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if ok, _ := filepath.Match("cursor-*.json", e.Name()); !ok {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxSessionRecord || now.Sub(info.ModTime()) <= sessionRetention {
			continue
		}
		name := filepath.Join("sessions", e.Name())
		raw, err := root.ReadFile(name)
		var record struct {
			Background *bool `json:"is_background_agent"`
		}
		if err != nil || json.Unmarshal(raw, &record) != nil || record.Background == nil || *record.Background {
			continue
		}
		if err := root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			failed = err
		}
	}
	return errors.Join(err, failed)
}
