// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// redirectVar is the one variable the hook compares with its --home. It and
// HOME, USERPROFILE and XDG_* are never used to locate state, policy, keys or
// the event log (guard-runtime §2.1 rule 5, SEC-21, ADR 0023).
const redirectVar = "SECRUNA_HOME"

// maxFindingPath is the schema limit of tamper.findings[].path.
const maxFindingPath = 4096

// maxRedirectMarkers bounds the files under state/env-redirect: the caller
// chooses the values, so their number is not limited by anything else.
const maxRedirectMarkers = 64

// envRedirect reports whether the SECRUNA_HOME of the hook's environment names
// another directory than home, the --home of the registration, and returns its
// normalised value. Unset or empty is no redirect; a relative value always is.
// Another spelling of the same existing directory (/var and /private/var on
// macOS) is no redirect.
func envRedirect(env func(string) string, home string) (string, bool) {
	v := env(redirectVar)
	if v == "" {
		return "", false
	}
	v = filepath.Clean(v)
	if !filepath.IsAbs(v) {
		return v, true
	}
	h := filepath.Clean(home)
	if v == h || (runtime.GOOS == "darwin" || runtime.GOOS == "windows") && strings.EqualFold(v, h) { // case-insensitive file systems by default
		return v, false
	}
	return v, !sameDirectory(v, h)
}

// sameDirectory reports whether both paths lead to one existing directory. A
// path that cannot be examined is another directory. value comes from the
// caller's environment: a Windows network or device path is not opened.
func sameDirectory(value, home string) bool {
	if strings.HasPrefix(filepath.VolumeName(value), `\\`) {
		return false
	}
	v, err := os.Stat(value)
	if err != nil {
		return false
	}
	h, err := os.Stat(home)
	return err == nil && v.IsDir() && os.SameFile(v, h)
}

// recordEnvRedirect appends guard.tamper.detected with finding env_redirect,
// once per distinct value: a marker named by the value's digest under
// state/env-redirect is created after the record was appended. A lock keeps
// hooks that run at the same moment from recording one value twice; without it
// the value is recorded all the same. The decision is not affected; the hook
// continues with --home. A failure here records nothing more and is not a
// failure of the hook.
func recordEnvRedirect(ctx context.Context, env func(string) string, home string, envelope func() event.Envelope, appendRecord func(context.Context, event.Record) error) {
	value, redirected := envRedirect(env, home)
	if !redirected || ctx.Err() != nil {
		return
	}
	dir := filepath.Join(home, "state", "env-redirect")
	marker := filepath.Join(dir, conversationDigest(value)[:32])
	if reported(marker) {
		return // do not repeat on every call
	}
	if os.MkdirAll(filepath.Dir(dir), 0o700) == nil {
		if lock, err := fslock.Acquire(ctx, dir+".lock", fslock.Options{}); err == nil {
			defer func() { _ = lock.Release() }()
			if reported(marker) {
				return // by the hook that held the lock
			}
		}
	}
	// Absent, unreadable or not a regular file: record. An unusable marker
	// repeats the finding on every call rather than silencing it.
	var set *secrets.Set
	path := set.Redact(value, secrets.FormLog)
	if len(path) > maxFindingPath {
		path = redirectVar
	}
	rec, err := event.NewTamperDetected(envelope(), schema.Tamper{Trigger: "hook", Findings: []schema.TamperFinding{{Client: "secruna", Path: path, Key: redirectVar, State: "env_redirect"}}})
	if err != nil || appendRecord(ctx, rec) != nil {
		return
	}
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	f, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: a digest-named file under the registration home.
	if err == nil {
		_ = f.Close()
		pruneRedirectMarkers(dir, filepath.Base(marker))
	}
}

func reported(marker string) bool {
	info, err := os.Lstat(marker)
	return err == nil && info.Mode().IsRegular()
}

// pruneRedirectMarkers removes the oldest markers beyond maxRedirectMarkers,
// never the one just created. A removed value is recorded again when it returns.
func pruneRedirectMarkers(dir, created string) {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) <= maxRedirectMarkers {
		return
	}
	var old []os.FileInfo
	for _, e := range entries {
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() && e.Name() != created {
			old = append(old, info)
		}
	}
	slices.SortStableFunc(old, func(a, b os.FileInfo) int { return a.ModTime().Compare(b.ModTime()) })
	for _, info := range old[:max(0, len(old)+1-maxRedirectMarkers)] {
		_ = os.Remove(filepath.Join(dir, info.Name()))
	}
}
