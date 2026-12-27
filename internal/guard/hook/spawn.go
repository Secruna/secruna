// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
)

const (
	syncSpacing   = 60 * time.Second // guard-runtime §2.6 condition 2
	syncRaceGuard = time.Second      // §2.6 condition 3: another process spawned within this
	spawnLogEvery = time.Hour        // a failed spawn is logged at most this often
)

// syncSpawn is everything spawnSync needs; Start is os.StartProcess outside tests, and Failed records one
// failed spawn (rate-limited by the caller).
type syncSpawn struct {
	Home    string
	Session bool // a session-start event: the 60-second spacing does not apply
	Now     func() time.Time
	Env     func(string) string
	Start   func(name string, argv []string, attr *os.ProcAttr) (*os.Process, error)
	Failed  func(context.Context)
}

// spawnSync starts `secruna sync --background` detached when guard-runtime §2.6 says so and reports whether it
// did. It performs no network I/O and never waits for the child; nothing it does changes the decision.
func spawnSync(ctx context.Context, s syncSpawn) bool {
	if ctx.Err() != nil {
		return false
	}
	if _, err := os.Lstat(filepath.Join(s.Home, "control", "device.json")); err != nil {
		return false // not enrolled
	}
	stamp := filepath.Join(s.Home, "state", "sync.spawn")
	now := s.Now()
	if !s.due(stamp, now) {
		return false
	}
	// The race of parallel hooks: one at a time decides under a lock it never waits for, and publishes its
	// stamp by rename; a hook that finds a stamp younger than 1 s lost.
	lock, err := fslock.Acquire(ctx, stamp+".lock", fslock.Options{Budget: time.Nanosecond, Sleep: func(time.Duration) {}})
	if err != nil {
		return false
	}
	won := s.due(stamp, now) && publish(stamp, now)
	_ = lock.Release()
	if !won {
		return false
	}
	bin, ok := syncBinary(ctx, s.Home)
	if !ok {
		s.Failed(ctx)
		return false
	}
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		s.Failed(ctx)
		return false
	}
	defer func() { _ = null.Close() }()
	reason := "hook"
	if s.Session {
		reason = "session_start"
	}
	// The environment secruna sync inherits (guard-runtime §2.6 step 4); the home is passed as --home.
	var env []string
	for _, k := range []string{
		"HOME", "USERPROFILE", "PATH", "TMPDIR", "TEMP", "LANG",
		"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
	} {
		if v := s.Env(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	p, err := s.Start(bin, []string{bin, "sync", "--background", "--reason", reason, "--home", s.Home}, &os.ProcAttr{
		Dir: s.Home, Env: env, Files: []*os.File{null, null, null}, Sys: detached(),
	})
	if err != nil {
		s.Failed(ctx)
		return false
	}
	_ = p.Release()
	return true
}

// due reports whether the stamp allows a spawn: absent, or older than 60 s (any age above 1 s for a session start).
// A stamp more than 60 s in the future is stale: the clock was set back after it, and waiting for the clock to
// catch up would stop every sync until then.
func (s syncSpawn) due(stamp string, now time.Time) bool {
	info, err := os.Stat(stamp)
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	if err != nil {
		return false
	}
	age := now.Sub(info.ModTime())
	return age < -syncSpacing || (age >= syncRaceGuard && (s.Session || age >= syncSpacing))
}

// publish replaces the stamp atomically with a fresh one dated now and confirms that it is still ours.
func publish(stamp string, now time.Time) bool {
	token := randomID(16)
	if token == "" {
		return false
	}
	tmp := stamp + "." + token
	if err := os.WriteFile(tmp, []byte(token), 0o600); err != nil {
		return false
	}
	_ = os.Chtimes(tmp, now, now) // the time due compares against; left at the write time when it fails
	if err := os.Rename(tmp, stamp); err != nil {
		_ = os.Remove(tmp)
		return false
	}
	raw, err := os.ReadFile(stamp) //nolint:gosec // G304: the designed state path under --home.
	return err == nil && string(raw) == token
}

// syncBinary is binary.path of state/applied.json when it is an absolute path to a regular file (SEC-36).
func syncBinary(ctx context.Context, home string) (string, bool) {
	var manifest struct {
		Binary struct {
			Path string `json:"path"`
		} `json:"binary"`
	}
	if present, err := readState(ctx, filepath.Join(home, "state", "applied.json"), &manifest); err != nil || !present {
		return "", false
	}
	bin := manifest.Binary.Path
	if !filepath.IsAbs(bin) {
		return "", false
	}
	info, err := os.Stat(bin)
	return bin, err == nil && info.Mode().IsRegular()
}

// spawnFailureDue reports whether a failed spawn at now is logged: at most once per hour, by the modification
// time of state/sync.spawn_failed, which it then sets. A marker that cannot be read or written logs.
func spawnFailureDue(ctx context.Context, home string, now time.Time) bool {
	if ctx.Err() != nil {
		return false
	}
	marker := filepath.Join(home, "state", "sync.spawn_failed")
	if info, err := os.Stat(marker); err == nil && now.Sub(info.ModTime()) < spawnLogEvery && !now.Before(info.ModTime()) {
		return false
	}
	if os.MkdirAll(filepath.Dir(marker), 0o700) == nil && os.WriteFile(marker, nil, 0o600) == nil {
		_ = os.Chtimes(marker, now, now)
	}
	return true
}
