// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package state_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/state"
)

// tamperHome is a Guard home whose state/tamper.json holds data with the mtime at.
func tamperHome(tb testing.TB, data string, at time.Time) string {
	tb.Helper()
	home := tb.TempDir()
	p := filepath.Join(home, "state", "tamper.json")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		tb.Fatal(err)
	}
	if err := errors.Join(os.WriteFile(p, []byte(data), 0o600), os.Chtimes(p, at, at)); err != nil {
		tb.Fatal(err)
	}
	return home
}

// An invalid tamper.json is the zero state and an error: nothing of it is trusted.
func TestLoadTamperInvalid(t *testing.T) {
	t.Parallel()
	for name, data := range map[string]string{
		"empty":                "",
		"truncated":            `{"schema":"secruna.tamper/v1","accepted_changes":[`,
		"no schema":            `{"last_check_at":"2026-11-22T14:00:00Z"}`,
		"other schema":         `{"schema":"secruna.tamper/v2"}`,
		"unknown member":       `{"schema":"secruna.tamper/v1","x":1}`,
		"trailing data":        `{"schema":"secruna.tamper/v1"}{}`,
		"wrong type":           `{"schema":"secruna.tamper/v1","accepted_changes":{}}`,
		"hook scheduling form": `{"last_check_at":"2026-11-22T14:00:00Z","retention_day":"2026-11-22","last_digest":"x"}`,
		"too large":            `{"schema":"secruna.tamper/v1","last_digest":"` + strings.Repeat("a", 256<<10) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st, err := state.LoadTamper(t.Context(), tamperHome(t, data, pauseAt(0)))
			if !errors.Is(err, state.ErrTamperStore) {
				t.Errorf("err = %v, want ErrTamperStore", err)
			}
			if d := cmp.Diff(state.TamperState{Schema: state.TamperSchema}, st); d != "" {
				t.Errorf("state (-want +got):\n%s", d)
			}
		})
	}
}

// A refused tamper.json is the zero state, and an accepted one survives a save and a load.
func TestLoadTamperRoundTrip(t *testing.T) {
	t.Parallel()
	for _, data := range []string{
		`{"schema":"secruna.tamper/v1"}`,
		`{"schema":"secruna.tamper/v1","last_check_at":"2026-11-20T09:00:00Z","last_digest":"sha256:0",` +
			`"accepted_changes":[{"path":"/a","base_sha256":"b","sha256":"c","size":1,"mtime_ns":2}],` +
			`"hook_settings":[{"client":"codex","path":"/a","size":1,"mtime_ns":2}],"log":{"file":"2026-11-20.jsonl"}}`,
		`{"schema":"secruna.tamper/v1"}{}`,
		`{"accepted_changes":[`,
	} {
		t.Run(data, func(t *testing.T) {
			t.Parallel()
			home := tamperHome(t, data, pauseAt(0))
			st, err := state.LoadTamper(t.Context(), home)
			if err != nil {
				if d := cmp.Diff(state.TamperState{Schema: state.TamperSchema}, st); d != "" {
					t.Fatalf("refused, but not the zero state (-want +got):\n%s", d)
				}
				return
			}
			st.LastCheckAt = pauseAt(time.Hour) // the file's mtime is this member; an arbitrary year is not one
			if err := state.SaveTamper(t.Context(), home, st); err != nil {
				t.Fatal(err)
			}
			again, err := state.LoadTamper(t.Context(), home)
			if err != nil {
				t.Fatal(err)
			}
			if d := cmp.Diff(st, again); d != "" {
				t.Fatalf("after a save and a load (-want +got):\n%s", d)
			}
		})
	}
}
