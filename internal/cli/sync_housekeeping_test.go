// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/guard/grants"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/pkg/event"
)

// housekeepingHome is an enrolled home with local state of every kind that sync tidies, old and current. It returns
// the paths below home that must go and those that must stay.
func housekeepingHome(t *testing.T, now time.Time) (home string, gone, kept []string) {
	t.Helper()
	home = filepath.Join(statusHome(t), ".secruna")
	if err := controlclient.SaveDevice(t.Context(), home, loginDeviceFixture(t)); err != nil {
		t.Fatal(err)
	}
	file := func(remove bool, name string, age time.Duration, data []byte) {
		t.Helper()
		path := filepath.Join(home, name)
		statusWrite(t, path, data)
		if err := os.Chtimes(path, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
		if remove {
			gone = append(gone, name)
		} else {
			kept = append(kept, name)
		}
	}
	const day = 24 * time.Hour

	// The event log: a file past the 30 days of retention and a recent one.
	for _, age := range []time.Duration{40 * day, 3 * day} {
		at := now.Add(-age)
		if err := appendGuardEvent(t.Context(), home, "0.1.0", func() time.Time { return at }, func(env event.Envelope) (event.Record, error) {
			return event.NewResumed(env, "expiry")
		}); err != nil {
			t.Fatal(err)
		}
	}
	gone = append(gone, "events/"+now.Add(-40*day).Format("2006-01-02")+".jsonl")
	kept = append(kept, "events/"+now.Add(-3*day).Format("2006-01-02")+".jsonl")

	// Pending decisions, grants and consumed grants.
	grant := func(ref string, age time.Duration) []byte {
		created := now.Add(-age)
		raw, err := json.Marshal(grants.Record{
			DecisionRef: ref, GrantKey: grants.Key("sha256:"+strings.Repeat("a", 64), "user/ask"), ActionFingerprint: "sha256:" + strings.Repeat("a", 64), RuleID: "user/ask",
			CreatedAt: created, ExpiresAt: created.Add(grants.Validity), ApprovedAt: created, GrantExpiresAt: created.Add(grants.Validity),
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	file(true, "state/grants/pending/d_aaaaaa.json", time.Hour, grant("d_aaaaaa", time.Hour))
	file(false, "state/grants/pending/d_bbbbbb.json", time.Minute, grant("d_bbbbbb", time.Minute))
	file(true, "state/grants/granted/old.json", time.Hour, grant("d_cccccc", time.Hour))
	file(false, "state/grants/granted/new.json", time.Minute, grant("d_dddddd", time.Minute))
	file(true, "state/grants/consumed/old.json", 8*day, grant("d_eeeeee", 8*day))
	file(false, "state/grants/consumed/new.json", 6*day, grant("d_ffffff", 6*day))

	// Session records. One that makes a session unattended, or that cannot be read, stays: without it the session
	// would count as interactive again.
	file(true, "state/sessions/cursor-0000000000000001.json", 8*day, []byte(`{"client":"cursor","is_background_agent":false}`))
	file(false, "state/sessions/cursor-0000000000000002.json", 6*day, []byte(`{"client":"cursor","is_background_agent":false}`))
	file(false, "state/sessions/cursor-0000000000000003.json", 8*day, []byte(`{"client":"cursor","is_background_agent":true}`))
	file(false, "state/sessions/cursor-0000000000000004.json", 8*day, []byte(`{"client":"cursor"}`))
	file(false, "state/sessions/cursor-0000000000000005.json", 8*day, []byte(`{"client":`))
	file(false, "state/sessions/unattended-"+strings.Repeat("0", 64), 8*day, []byte("env_ci"))

	// Trust entries: one repository still exists, one does not.
	here := t.TempDir()
	trust, err := json.Marshal(state.TrustFile{Schema: "secruna.trust/v1", Entries: []state.TrustEntry{
		{RepoRoot: here, RepoRemote: "<local>", PolicySHA256: "sha256:" + strings.Repeat("1", 64), TrustedAt: "2026-11-01T00:00:00.000Z"},
		{RepoRoot: filepath.Join(here, "removed"), RepoRemote: "<local>", PolicySHA256: "sha256:" + strings.Repeat("2", 64), TrustedAt: "2026-11-01T00:00:00.000Z"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	file(false, "state/trust.json", 0, trust)
	return home, gone, kept
}

// syncOffline runs secruna sync against a Control that does not answer and returns its exit code and stderr.
func syncOffline(t *testing.T, home, reason string, now time.Time) (int, string) {
	t.Helper()
	ctx := withSyncDeps(t.Context(), syncDeps{
		now:    func() time.Time { return now },
		jitter: func() float64 { return 0 },
		key: func(context.Context) (ed25519.PrivateKey, error) {
			return ed25519.NewKeyFromSeed(make([]byte, 32)), nil
		},
		transport: syncRoundTrip(func(*http.Request) (*http.Response, error) { return nil, errors.New("no route to host") }),
	})
	var stdout, stderr bytes.Buffer
	code := Run(ctx, []string{"sync", "--home", home, "--reason", reason}, &stdout, &stderr, Build{Version: "0.1.0"})
	return code, stderr.String()
}

// TestSyncHousekeeping: secruna sync removes expired local state also when Control cannot be reached: event files
// past their retention, expired pending decisions and grants, consumed grants and interactive session records older
// than 7 days, and trust entries of repositories that no longer exist. Everything current stays.
func TestSyncHousekeeping(t *testing.T) {
	now := time.Date(2026, 11, 22, 15, 0, 0, 0, time.UTC)
	home, gone, kept := housekeepingHome(t, now)
	if code, stderr := syncOffline(t, home, "timer", now); code != ExitFindings || strings.Contains(stderr, "housekeeping") {
		t.Fatalf("sync: exit %d, stderr %q", code, stderr)
	}
	for _, name := range gone {
		if _, err := os.Lstat(filepath.Join(home, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s was not removed (%v)", name, err)
		}
	}
	for _, name := range kept {
		if _, err := os.Lstat(filepath.Join(home, name)); err != nil {
			t.Errorf("%s was removed (%v)", name, err)
		}
	}
	if f, err := (state.TrustStore{Home: home}).Load(t.Context()); err != nil || len(f.Entries) != 1 || strings.HasSuffix(f.Entries[0].RepoRoot, "removed") {
		t.Errorf("trust entries = %+v, %v", f.Entries, err)
	}
	if n := len(guardEvents(t, home, grants.EventExpired)); n != 2 {
		t.Errorf("%d %s records, want one for the decision and one for the grant", n, grants.EventExpired)
	}
	if v, err := eventlog.Verify(t.Context(), home); err != nil || v.Failure != nil {
		t.Errorf("the event log does not verify after retention: %+v, %v", v, err)
	}
}

// TestSyncHousekeepingFailure: a part of the housekeeping that fails is named on stderr, does not hold back the
// parts after it and does not change the outcome of the sync. The run is inside the back-off window, which skips
// Control but not the housekeeping.
func TestSyncHousekeepingFailure(t *testing.T) {
	now := time.Date(2026, 11, 22, 15, 0, 0, 0, time.UTC)
	home, _, _ := housekeepingHome(t, now)
	statusWrite(t, filepath.Join(home, "state", "sync.json"), []byte(`{"backoff":{"failures":1,"next_attempt_at":"2026-11-22T15:10:00.000Z"}}`))
	if err := os.RemoveAll(filepath.Join(home, "state", "grants")); err != nil {
		t.Fatal(err)
	}
	statusWrite(t, filepath.Join(home, "state", "grants"), []byte("not a directory"))
	code, stderr := syncOffline(t, home, "timer", now)
	if code != ExitOK || stderr != "secruna sync: local housekeeping not completed: pending decisions and grants\n" {
		t.Fatalf("sync: exit %d, stderr %q", code, stderr)
	}
	if _, err := os.Lstat(filepath.Join(home, "state/sessions/cursor-0000000000000001.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a failed part held back the next one: %v", err)
	}
}
