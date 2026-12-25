// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package state_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/pkg/policy"
)

// pauseEvent is one guard.paused or guard.resumed event the store asked to log.
type pauseEvent struct{ Type, EndedBy string }

type pauseClock struct{ now time.Time }

func (c *pauseClock) Now() time.Time { return c.now }

// pauseAt is d after the injected time at which the tests start a pause.
func pauseAt(d time.Duration) time.Time { return time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC).Add(d) }

func newPauseStore(t *testing.T) (state.PauseStore, *pauseClock, *[]pauseEvent) {
	t.Helper()
	c := &pauseClock{now: pauseAt(0)}
	events := &[]pauseEvent{}
	return state.PauseStore{
		Home: t.TempDir(),
		Now:  c.Now,
		Log: func(_ context.Context, typ string, _ state.Pause, endedBy string) error {
			*events = append(*events, pauseEvent{typ, endedBy})
			return nil
		},
	}, c, events
}

// allowed are the settings of a policy that allows pausing without a cooldown.
func allowed() state.PauseSettings { return state.PauseSettings{AllowPause: true} }

func pauseFile(home string) string { return filepath.Join(home, "state", "pause.json") }

func active(t *testing.T, s state.PauseStore) bool {
	t.Helper()
	_, ok, err := s.Active(t.Context())
	if err != nil {
		t.Fatalf("Active: %v", err)
	}
	return ok
}

// TestPauseDuration: --for accepts 1m to 60m; 61m and anything unparsable are refused
// (acceptance criterion 4).
func TestPauseDuration(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]time.Duration{"1m": time.Minute, "15m": 15 * time.Minute, "60m": time.Hour, "1h": time.Hour} {
		if got, err := state.ParsePauseDuration(in); err != nil || got != want {
			t.Errorf("ParsePauseDuration(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"61m", "1h1s", "59s", "0m", "-5m", "", "15", "abc", "15 m"} {
		if _, err := state.ParsePauseDuration(in); !errors.Is(err, state.ErrPauseArgs) {
			t.Errorf("ParsePauseDuration(%q) = %v, want ErrPauseArgs", in, err)
		}
	}
}

// TestPauseStartAndExpiry: acceptance criterion 2 (US-3.17 row 1) at the store: a 15-minute
// pause is active for 15 minutes, written in the form the hook reads, logged as guard.paused;
// the first process after expiry deletes the file and logs guard.resumed (ended_by: expiry)
// once.
func TestPauseStartAndExpiry(t *testing.T) {
	t.Parallel()
	s, c, events := newPauseStore(t)
	p, err := s.Start(t.Context(), 15*time.Minute, "bootstrap script", allowed())
	if err != nil {
		t.Fatal(err)
	}
	want := state.Pause{StartedAt: pauseAt(0), Until: pauseAt(15 * time.Minute), Reason: "bootstrap script"}
	if diff := cmp.Diff(want, p); diff != "" {
		t.Fatalf("pause (-want +got):\n%s", diff)
	}
	// The hook reads started_at and until (internal/guard/hook pipeline.go).
	raw, err := os.ReadFile(pauseFile(s.Home))
	if err != nil {
		t.Fatal(err)
	}
	var hook struct {
		StartedAt time.Time `json:"started_at"`
		Until     time.Time `json:"until"`
		Reason    string    `json:"reason"`
	}
	if err := json.Unmarshal(raw, &hook); err != nil || !hook.StartedAt.Equal(want.StartedAt) || !hook.Until.Equal(want.Until) || hook.Reason != want.Reason {
		t.Fatalf("pause.json = %s (%v)", raw, err)
	}
	if info, err := os.Stat(pauseFile(s.Home)); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("pause.json mode: %v %v", info, err)
	}
	c.now = pauseAt(15*time.Minute - time.Second)
	if !active(t, s) {
		t.Fatal("not paused one second before until")
	}
	c.now = pauseAt(15 * time.Minute)
	for range 2 {
		if active(t, s) {
			t.Fatal("paused at until")
		}
	}
	if _, err := os.Stat(pauseFile(s.Home)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired pause.json not deleted: %v", err)
	}
	if diff := cmp.Diff([]pauseEvent{{state.EventPaused, ""}, {state.EventResumed, state.EndedByExpiry}}, *events); diff != "" {
		t.Fatalf("events (-want +got):\n%s", diff)
	}
}

// TestPauseRefusals: allow_pause: false (US-3.17 row 3), bad arguments and an active pause are
// refused; nothing is written or logged.
func TestPauseRefusals(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		d      time.Duration
		reason string
		set    state.PauseSettings
		want   error
	}{
		{"allow_pause false", 15 * time.Minute, "bootstrap script", state.PauseSettings{}, state.ErrPauseForbidden},
		{"61 minutes", 61 * time.Minute, "bootstrap script", allowed(), state.ErrPauseArgs},
		{"30 seconds", 30 * time.Second, "bootstrap script", allowed(), state.ErrPauseArgs},
		{"no reason", 15 * time.Minute, "", allowed(), state.ErrPauseArgs},
		{"blank reason", 15 * time.Minute, "   ", allowed(), state.ErrPauseArgs},
		{"201 characters", 15 * time.Minute, strings.Repeat("é", 201), allowed(), state.ErrPauseArgs},
		{"control character", 15 * time.Minute, "boot\x1b[2Jstrap", allowed(), state.ErrPauseArgs},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, _, events := newPauseStore(t)
			if _, err := s.Start(t.Context(), tc.d, tc.reason, tc.set); !errors.Is(err, tc.want) {
				t.Fatalf("Start = %v, want %v", err, tc.want)
			}
			if _, err := os.Stat(pauseFile(s.Home)); !errors.Is(err, os.ErrNotExist) || len(*events) != 0 {
				t.Fatalf("a refused pause wrote a file (%v) or events %v", err, *events)
			}
		})
	}
	s, _, _ := newPauseStore(t)
	if _, err := s.Start(t.Context(), 15*time.Minute, "first", allowed()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Start(t.Context(), 60*time.Minute, "second", allowed()); !errors.Is(err, state.ErrPauseActive) {
		t.Fatalf("second Start = %v, want ErrPauseActive", err)
	}
}

// TestPauseReasonRedacted: a credential in the reason reaches neither state/pause.json nor the
// returned pause nor the event; the text around it stays.
func TestPauseReasonRedacted(t *testing.T) {
	t.Parallel()
	s, _, _ := newPauseStore(t)
	token := "gh" + "p_" + "0123456789abcdefghij" + "ABCDEFGHIJKLMNOP"
	var logged string
	s.Log = func(_ context.Context, _ string, p state.Pause, _ string) error { logged = p.Reason; return nil }
	p, err := s.Start(t.Context(), 15*time.Minute, "bootstrap with "+token, allowed())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(pauseFile(s.Home))
	if err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string]string{"pause.json": string(raw), "pause": p.Reason, "event": logged} {
		if strings.Contains(got, token) || !strings.Contains(got, "bootstrap with ") {
			t.Errorf("%s: the reason is not redacted, or lost its text", name)
		}
	}
}

// TestPauseEnd: --end deletes the file and logs guard.resumed (ended_by: command); without a
// pause it reports none.
func TestPauseEnd(t *testing.T) {
	t.Parallel()
	s, c, events := newPauseStore(t)
	if ended, err := s.End(t.Context()); err != nil || ended {
		t.Fatalf("End without a pause = %v, %v", ended, err)
	}
	if _, err := s.Start(t.Context(), 15*time.Minute, "bootstrap script", allowed()); err != nil {
		t.Fatal(err)
	}
	c.now = c.now.Add(5 * time.Minute)
	if ended, err := s.End(t.Context()); err != nil || !ended {
		t.Fatalf("End = %v, %v", ended, err)
	}
	if active(t, s) {
		t.Fatal("still paused after End")
	}
	if diff := cmp.Diff([]pauseEvent{{state.EventPaused, ""}, {state.EventResumed, state.EndedByCommand}}, *events); diff != "" {
		t.Fatalf("events (-want +got):\n%s", diff)
	}
}

// TestPauseCooldown: with pause_cooldown a new pause is refused for 10 minutes after the last
// one ended, by command or by expiry; without it a new pause is accepted at once.
func TestPauseCooldown(t *testing.T) {
	t.Parallel()
	cool := state.PauseSettings{AllowPause: true, PauseCooldown: true}
	s, c, _ := newPauseStore(t)
	if _, err := s.Start(t.Context(), 15*time.Minute, "one", cool); err != nil {
		t.Fatal(err)
	}
	c.now = pauseAt(5 * time.Minute)
	if _, err := s.End(t.Context()); err != nil {
		t.Fatal(err)
	}
	c.now = pauseAt(15*time.Minute - time.Second)
	if _, err := s.Start(t.Context(), 15*time.Minute, "two", cool); !errors.Is(err, state.ErrPauseCooldown) {
		t.Fatalf("Start in the cooldown = %v", err)
	}
	if _, err := s.Start(t.Context(), time.Minute, "two", allowed()); err != nil {
		t.Fatalf("Start without cooldown = %v", err)
	}
	// Ended by expiry at until (pauseAt(16m - 1s)), noticed later: the cooldown runs from until.
	c.now = pauseAt(20 * time.Minute)
	if active(t, s) {
		t.Fatal("expired pause active")
	}
	c.now = pauseAt(26*time.Minute - 2*time.Second)
	if _, err := s.Start(t.Context(), time.Minute, "three", cool); !errors.Is(err, state.ErrPauseCooldown) {
		t.Fatalf("Start in the cooldown after expiry = %v", err)
	}
	c.now = pauseAt(26*time.Minute - time.Second)
	if _, err := s.Start(t.Context(), time.Minute, "three", cool); err != nil {
		t.Fatalf("Start after the cooldown = %v", err)
	}
}

// TestPauseFailClosed: an unreadable or implausible pause.json is not a pause, a pause that
// cannot be logged is not left in place, and a new pause is refused over a corrupt file.
func TestPauseFailClosed(t *testing.T) {
	t.Parallel()
	for name, content := range map[string]string{
		"not json":     "not json",
		"unknown key":  `{"started_at":"2026-11-20T09:00:00Z","until":"2026-11-20T09:15:00Z","reason":"r","extra":1}`,
		"over an hour": `{"started_at":"2026-11-20T09:00:00Z","until":"2026-11-20T10:00:01Z","reason":"r"}`,
		"future start": `{"started_at":"2026-11-20T09:05:00Z","until":"2026-11-20T09:15:00Z","reason":"r"}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, _, _ := newPauseStore(t)
			if err := os.MkdirAll(filepath.Dir(pauseFile(s.Home)), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(pauseFile(s.Home), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, ok, _ := s.Active(t.Context()); ok {
				t.Fatal("an invalid pause.json is a pause")
			}
		})
	}
	s, _, _ := newPauseStore(t)
	s.Log = func(context.Context, string, state.Pause, string) error { return errors.New("log not writable") }
	if _, err := s.Start(t.Context(), 15*time.Minute, "bootstrap script", allowed()); err == nil {
		t.Fatal("Start succeeded although guard.paused could not be logged")
	}
	if _, err := os.Stat(pauseFile(s.Home)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an unlogged pause was left in place: %v", err)
	}
	s2, _, _ := newPauseStore(t)
	if err := os.MkdirAll(filepath.Dir(pauseFile(s2.Home)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pauseFile(s2.Home), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Start(t.Context(), 15*time.Minute, "bootstrap script", allowed()); !errors.Is(err, state.ErrPauseStore) {
		t.Fatalf("Start over a corrupt pause.json = %v", err)
	}
}

// TestPauseSettingsOf: allow_pause is the AND and pause_cooldown the OR over every layer; a
// layer that does not parse refuses.
func TestPauseSettingsOf(t *testing.T) {
	t.Parallel()
	doc := func(layer policy.Layer, settings string) policy.Input {
		return policy.Input{Data: []byte("version: 1\nname: acme\n" + settings), File: string(layer), Layer: layer}
	}
	cases := []struct {
		name string
		in   []policy.Input
		want state.PauseSettings
	}{
		{"no layer", nil, state.PauseSettings{AllowPause: true}},
		{"system forbids", []policy.Input{doc(policy.LayerSystem, "settings: {allow_pause: false}\n"), doc(policy.LayerUser, "settings: {allow_pause: true}\n")}, state.PauseSettings{}},
		{"org forbids", []policy.Input{doc(policy.LayerOrg, "settings: {allow_pause: false}\n")}, state.PauseSettings{}},
		{"cooldown", []policy.Input{doc(policy.LayerSystem, "settings: {pause_cooldown: true}\n"), doc(policy.LayerUser, "")}, state.PauseSettings{AllowPause: true, PauseCooldown: true}},
	}
	for _, tc := range cases {
		got, err := state.PauseSettingsOf(tc.in)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
	if _, err := state.PauseSettingsOf([]policy.Input{{Data: []byte("version: ["), File: "system", Layer: policy.LayerSystem}}); err == nil {
		t.Fatal("an unparsable layer gave settings")
	}
}

// TestPauseActiveWithoutLog: a reader without a Log (guard status) sees an expired pause as no
// pause, does not panic, and leaves the file for a reader with a Log to record guard.resumed;
// a running pause is still reported.
func TestPauseActiveWithoutLog(t *testing.T) {
	t.Parallel()
	s, c, events := newPauseStore(t)
	if _, err := s.Start(t.Context(), 15*time.Minute, "bootstrap script", allowed()); err != nil {
		t.Fatal(err)
	}
	reader := state.PauseStore{Home: s.Home, Now: c.Now}
	if !active(t, reader) {
		t.Fatal("a running pause is not reported")
	}
	if _, err := reader.End(t.Context()); !errors.Is(err, state.ErrPauseStore) {
		t.Fatalf("End without Log = %v, want ErrPauseStore", err)
	}
	if !active(t, s) {
		t.Fatal("End without Log removed the pause")
	}
	c.now = pauseAt(15 * time.Minute)
	if active(t, reader) {
		t.Fatal("an expired pause is reported")
	}
	if _, err := os.Stat(pauseFile(s.Home)); err != nil {
		t.Fatalf("the reader removed the expired pause without logging guard.resumed: %v", err)
	}
	if _, err := reader.Start(t.Context(), 15*time.Minute, "again", allowed()); !errors.Is(err, state.ErrPauseStore) {
		t.Fatalf("Start without Log = %v, want ErrPauseStore", err)
	}
	if active(t, s) {
		t.Fatal("expired pause is active")
	}
	if active(t, s) {
		t.Fatal("expired pause is active on a subsequent read")
	}
	want := []pauseEvent{{state.EventPaused, ""}, {state.EventResumed, state.EndedByExpiry}}
	if diff := cmp.Diff(want, *events); diff != "" {
		t.Fatalf("events (-want +got):\n%s", diff)
	}
}

// FuzzPauseFile: no content of pause.json panics Active, an error is never a pause, and a pause
// it reports lasts at most 60 minutes and contains now.
func FuzzPauseFile(f *testing.F) {
	f.Add(`{"started_at":"2026-11-20T09:00:00Z","until":"2026-11-20T09:15:00Z","reason":"r"}`)
	f.Add(`{"started_at":"2026-11-20T09:00:00Z","until":"2026-11-20T11:00:00Z","reason":"r"}`)
	f.Add("{")
	f.Fuzz(func(t *testing.T, content string) {
		home := t.TempDir()
		if err := os.MkdirAll(filepath.Join(home, "state"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pauseFile(home), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		now := pauseAt(5 * time.Minute)
		s := state.PauseStore{Home: home, Now: func() time.Time { return now }, Log: func(context.Context, string, state.Pause, string) error { return nil }}
		p, ok, err := s.Active(context.Background())
		if ok && (err != nil || p.Until.Sub(p.StartedAt) > state.MaxPause || now.Before(p.StartedAt) || !now.Before(p.Until)) {
			t.Fatalf("invalid pause reported: %+v %v", p, err)
		}
	})
}

// TestPauseLoggedBeforeWritten: guard.paused is recorded before state/pause.json exists, so a
// process killed between the two steps leaves an event without a pause, never a pause without
// its event. A write that fails after the event leaves no pause in force.
func TestPauseLoggedBeforeWritten(t *testing.T) {
	t.Parallel()
	s, _, _ := newPauseStore(t)
	var existed []bool
	s.Log = func(context.Context, string, state.Pause, string) error {
		_, err := os.Stat(pauseFile(s.Home))
		existed = append(existed, !errors.Is(err, os.ErrNotExist))
		return nil
	}
	if _, err := s.Start(t.Context(), 15*time.Minute, "bootstrap script", allowed()); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]bool{false}, existed); diff != "" {
		t.Fatalf("pause.json present when guard.paused was logged (-want +got):\n%s", diff)
	}

	w, _, _ := newPauseStore(t)
	dir := filepath.Dir(pauseFile(w.Home))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	w.Log = func(context.Context, string, state.Pause, string) error { return os.Chmod(dir, 0o500) }
	if _, err := w.Start(t.Context(), 15*time.Minute, "bootstrap script", allowed()); !errors.Is(err, state.ErrPauseStore) {
		t.Fatalf("Start with an unwritable state directory = %v, want ErrPauseStore", err)
	}
	if _, err := os.Stat(pauseFile(w.Home)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a pause is in force although it was not written: %v", err)
	}
}

// TestPauseStartExcludesConcurrentStart: a Start that runs while another one is between its
// checks and its write is refused and logs nothing, so two concurrent pauses never both succeed.
// The bubble's clock carries the back-off of the lock.
func TestPauseStartExcludesConcurrentStart(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		first, _, events := newPauseStore(t)
		second := first
		record := first.Log
		var secondErr error
		first.Log = func(ctx context.Context, typ string, p state.Pause, endedBy string) error {
			_, secondErr = second.Start(ctx, 30*time.Minute, "second", allowed())
			return record(ctx, typ, p, endedBy)
		}
		if _, err := first.Start(t.Context(), 15*time.Minute, "first", allowed()); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(secondErr, state.ErrPauseStore) {
			t.Fatalf("concurrent Start = %v, want ErrPauseStore", secondErr)
		}
		if diff := cmp.Diff([]pauseEvent{{state.EventPaused, ""}}, *events); diff != "" {
			t.Fatalf("events (-want +got):\n%s", diff)
		}
		p, ok, err := second.Active(t.Context())
		if err != nil || !ok || p.Reason != "first" {
			t.Fatalf("pause in force = %+v, %v, %v; want the first", p, ok, err)
		}
	})
}

// blockEnded makes state/pause-ended.json unwritable and returns the function that undoes it.
func blockEnded(t *testing.T, home string) func() {
	t.Helper()
	dir := filepath.Join(home, "state", "pause-ended.json")
	if err := os.MkdirAll(filepath.Join(dir, "block"), 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
	}
}

// TestPauseExpiryKeepsCooldownRecord: when the end of an expired pause cannot be recorded, the
// pause is not in force and its file stays, so that a later process records the end, logs
// guard.resumed once and the cooldown holds.
func TestPauseExpiryKeepsCooldownRecord(t *testing.T) {
	t.Parallel()
	cool := state.PauseSettings{AllowPause: true, PauseCooldown: true}
	s, c, events := newPauseStore(t)
	if _, err := s.Start(t.Context(), 15*time.Minute, "one", cool); err != nil {
		t.Fatal(err)
	}
	unblock := blockEnded(t, s.Home)
	c.now = pauseAt(16 * time.Minute)
	if _, ok, err := s.Active(t.Context()); ok || !errors.Is(err, state.ErrPauseStore) {
		t.Fatalf("Active = %v, %v; want no pause and ErrPauseStore", ok, err)
	}
	if _, err := s.Start(t.Context(), time.Minute, "two", allowed()); !errors.Is(err, state.ErrPauseStore) {
		t.Fatalf("Start over an unrecorded end = %v, want ErrPauseStore", err)
	}
	unblock()
	if _, err := s.Start(t.Context(), time.Minute, "two", cool); !errors.Is(err, state.ErrPauseCooldown) {
		t.Fatalf("Start in the cooldown = %v, want ErrPauseCooldown", err)
	}
	if active(t, s) {
		t.Fatal("expired pause active")
	}
	if diff := cmp.Diff([]pauseEvent{{state.EventPaused, ""}, {state.EventResumed, state.EndedByExpiry}}, *events); diff != "" {
		t.Fatalf("events (-want +got):\n%s", diff)
	}
}

// TestPauseEndWithoutCooldownRecord: End restores enforcement and logs guard.resumed even when
// the cooldown record cannot be written; it reports the error, and while the record stays
// unreadable pause_cooldown refuses a new pause.
func TestPauseEndWithoutCooldownRecord(t *testing.T) {
	t.Parallel()
	cool := state.PauseSettings{AllowPause: true, PauseCooldown: true}
	s, c, events := newPauseStore(t)
	if _, err := s.Start(t.Context(), 15*time.Minute, "one", cool); err != nil {
		t.Fatal(err)
	}
	blockEnded(t, s.Home)
	c.now = pauseAt(5 * time.Minute)
	if ended, err := s.End(t.Context()); !ended || !errors.Is(err, state.ErrPauseStore) {
		t.Fatalf("End = %v, %v; want true and ErrPauseStore", ended, err)
	}
	if active(t, s) {
		t.Fatal("still paused after End")
	}
	if diff := cmp.Diff([]pauseEvent{{state.EventPaused, ""}, {state.EventResumed, state.EndedByCommand}}, *events); diff != "" {
		t.Fatalf("events (-want +got):\n%s", diff)
	}
	if _, err := s.Start(t.Context(), time.Minute, "two", cool); !errors.Is(err, state.ErrPauseStore) {
		t.Fatalf("Start with an unreadable cooldown record = %v, want ErrPauseStore", err)
	}
}

// TestPauseStateFilesProtected:state/pause-ended.json, on which pause_cooldown depends, and
// state/exceptions.lock lie inside the Guard home, which the protected set of the built-in rule
// guard-files-write covers as a whole, so an agent cannot delete them to skip the cooldown.
func TestPauseStateFilesProtected(t *testing.T) {
	t.Parallel()
	home := "/home/alice/.secruna"
	set, err := selfprotect.Protected(selfprotect.Host{OS: "linux", Home: "/home/alice", GuardHome: home})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(set, home+"/**") {
		t.Fatalf("the Guard home is not protected as a whole: %v", set)
	}
	for _, name := range []string{"state/pause.json", "state/pause-ended.json", "state/exceptions.lock", "exceptions.yaml"} {
		if p := path.Join(home, name); !strings.HasPrefix(p, home+"/") {
			t.Fatalf("%s is outside the Guard home", p)
		}
	}
}
