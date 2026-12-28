// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/platform/fslock"
)

// holdLock takes the lock of the store's file as another process does.
func holdLock(t *testing.T, s Store) *fslock.Lock {
	t.Helper()
	path := filepath.Join(filepath.Dir(s.Path), "state", "config.lock")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	lock, err := fslock.Acquire(t.Context(), path, fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return lock
}

// TestConcurrentChangeIsKept: a change that waits for another one reads the file only when the other one is
// done, so neither is lost.
func TestConcurrentChangeIsKept(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change func(Store) error
		want   map[string]string
	}{
		"set": {
			func(s Store) error { return s.Set(t.Context(), "log.retention_days", "90") },
			map[string]string{"log.detail": "full", "log.durability": "strict", "log.retention_days": "90"},
		},
		"unset": {
			func(s Store) error { return s.Unset(t.Context(), "log.durability") },
			map[string]string{"log.detail": "full"},
		},
	} {
		s := Store{Path: filepath.Join(t.TempDir(), "config.yaml")}
		if err := os.WriteFile(s.Path, []byte("log:\n  durability: strict\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		lock, waited := holdLock(t, s), false
		s.LockOptions = fslock.Options{
			Now: func() time.Time { return time.Time{} },
			Sleep: func(time.Duration) {
				if waited {
					return
				}
				waited = true
				// The other process finishes its change, then lets go.
				if err := os.WriteFile(s.Path, []byte("log:\n  detail: full\n  durability: strict\n"), 0o600); err != nil {
					t.Error(err)
				}
				if err := lock.Release(); err != nil {
					t.Error(err)
				}
			},
		}
		if err := tc.change(s); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !waited {
			t.Errorf("%s did not wait for the lock", name)
		}
		got, err := s.read(t.Context())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if diff := cmp.Diff(tc.want, got); diff != "" {
			t.Errorf("%s: values (-want +got):\n%s", name, diff)
		}
	}
}

// TestLockTimeout: when the lock stays held, the change is refused and the file is left as it was; reading needs
// no lock.
func TestLockTimeout(t *testing.T) {
	t.Parallel()
	s := Store{Path: filepath.Join(t.TempDir(), "config.yaml")}
	before := "log:\n  detail: full\n"
	if err := os.WriteFile(s.Path, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	lock := holdLock(t, s)
	defer func() { _ = lock.Release() }()
	now := time.Time{}
	s.LockOptions = fslock.Options{Now: func() time.Time { return now }, Sleep: func(time.Duration) { now = now.Add(time.Hour) }}
	for name, err := range map[string]error{
		"set":   s.Set(t.Context(), "log.detail", "minimal"),
		"unset": s.Unset(t.Context(), "log.detail"),
	} {
		if !errors.Is(err, fslock.ErrTimeout) {
			t.Errorf("%s under a held lock: %v, want ErrTimeout", name, err)
		}
	}
	if data, err := os.ReadFile(s.Path); err != nil || string(data) != before {
		t.Errorf("file changed: %q %v", data, err)
	}
	if v, err := s.Get(t.Context(), "log.detail"); err != nil || v.String() != "full (user)" {
		t.Errorf("get under a held lock: %v %v", v, err)
	}
}
