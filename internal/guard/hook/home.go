// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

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

// maxMarkerSize is more than a daily file name, an offset and an event id need.
const maxMarkerSize = 128

// redirectWindow bounds the part of a daily file searched for a reported
// finding. A stored record is at most 16 KiB; records that other hooks
// appended at the same moment may precede the finding.
const redirectWindow = 64 << 10

const redirectState = "env_redirect"

const ownerMismatchState = "state_owner_mismatch"

// homeTrust is how far the hook relies on the directory --home names. The zero
// value trusts nothing.
type homeTrust int

const (
	homeForeign  homeTrust = iota // another user owns or may write it, or it cannot be examined
	homeReadable                  // the user's own, but others may read or enter it
	homePrivate                   // the user's own with mode 0700
)

// CheckHome reports whether the hook accepts home as its state directory: a
// directory of the current user with mode 0700, or one that does not exist yet
// (guard-runtime §2.1 rule 5). guard doctor uses it to explain a refusal.
func CheckHome(home string) error {
	if homeTrustOf(home, systemHome(), os.Geteuid()) != homePrivate {
		return errors.New("hook: the state directory is not the user's own with mode 0700")
	}
	return nil
}

// homeTrustOf examines home for the user id self. An absent directory is
// accepted, because the hook creates it with mode 0700. A symbolic link is
// followed when it is the user's own. system, the state root that a
// system-scope registration names for every user, belongs to root.
func homeTrustOf(home, system string, self int) homeTrust {
	link, err := os.Lstat(home)
	if errors.Is(err, fs.ErrNotExist) {
		return homePrivate
	}
	if err != nil {
		return homeForeign
	}
	dir, err := os.Stat(home)
	if err != nil || !dir.IsDir() {
		return homeForeign
	}
	return judgeHome(link, dir, filepath.Clean(home) == system, self)
}

// systemHome is the state root of system-scope registrations (guard-runtime
// §2.1 rule 6).
func systemHome() string {
	switch runtime.GOOS {
	case "darwin":
		return "/var/db/secruna"
	case "windows":
		return `C:\ProgramData\Secruna`
	}
	return "/var/lib/secruna"
}

// refuseHome is the answer when --home is not private: failure kind
// state_unreadable under the failure rule of guard-runtime §9.1. Only a
// directory that nobody else can write is used at all: its manifest may say
// observe, and the finding state_owner_mismatch is recorded in its log. In any
// other directory the manifest may be planted and the log a link, so nothing
// is read or written there and the rule fails closed.
func refuseHome(ctx context.Context, inv Invocation, in pipelineInputs, known *failures, trust homeTrust) answer {
	home := ""
	if trust == homeReadable {
		home = inv.Home
	}
	known.set(func(f *failures) { f.home, f.client, f.event, f.version = home, inv.Client, inv.Event, in.version })
	if home != "" {
		var set *secrets.Set
		finding := schema.TamperFinding{Client: "secruna", Path: set.Redact(home, secrets.FormLog), State: ownerMismatchState}
		rec, err := event.NewTamperDetected(event.Envelope{ID: in.newID(), TS: in.now(), Version: in.version}, schema.Tamper{Trigger: "hook", Findings: []schema.TamperFinding{finding}})
		appendAlone(ctx, home, in, rec, err)
	}
	if in.failed != nil {
		in.failed(FailureStateUnreadable)
	}
	if silentEvent(inv.Client, inv.Event) {
		return answer{}
	}
	known.prepare(ctx)
	return failure(FailureStateUnreadable)
}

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
// state/env-redirect says where in the event log the record is. The marker
// alone silences nothing, because anybody who can write there can create it:
// the log must hold the finding. A lock keeps hooks that run at the same
// moment from recording one value twice; without it the value is recorded all
// the same. The decision is not affected; the hook continues with --home. A
// failure here records nothing more and is not a failure of the hook.
func recordEnvRedirect(ctx context.Context, env func(string) string, home string, envelope func() event.Envelope, appendRecord func(context.Context, event.Record) error) {
	value, redirected := envRedirect(env, home)
	if !redirected || ctx.Err() != nil {
		return
	}
	dir := filepath.Join(home, "state", "env-redirect")
	marker := filepath.Join(dir, conversationDigest(value)[:32])
	if redirectReported(home, marker) {
		return // do not repeat on every call
	}
	if os.MkdirAll(filepath.Dir(dir), 0o700) == nil {
		if lock, err := fslock.Acquire(ctx, dir+".lock", fslock.Options{}); err == nil {
			defer func() { _ = lock.Release() }()
			if redirectReported(home, marker) {
				return // by the hook that held the lock
			}
		}
	}
	// Absent, unreadable or not backed by the log: record. An unusable marker
	// repeats the finding on every call rather than silencing it.
	var set *secrets.Set
	path := set.Redact(value, secrets.FormLog)
	if len(path) > maxFindingPath {
		path = redirectVar
	}
	e := envelope()
	rec, err := event.NewTamperDetected(e, schema.Tamper{Trigger: "hook", Findings: []schema.TamperFinding{{Client: "secruna", Path: path, Key: redirectVar, State: redirectState}}})
	if err != nil {
		return
	}
	position := logPosition(home, e.TS) + " " + e.ID
	if appendRecord(ctx, rec) != nil || os.MkdirAll(dir, 0o700) != nil {
		return
	}
	if info, err := os.Lstat(marker); err == nil && !info.IsDir() {
		_ = os.Remove(marker) // not backed by the log
	}
	f, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: a digest-named file under the registration home.
	if err == nil {
		_, _ = f.WriteString(position) // a partly written marker is not backed by the log
		_ = f.Close()
		pruneRedirectMarkers(dir, filepath.Base(marker))
	}
}

// logPosition is "<daily file> <offset>", the end of the daily file that takes
// a record of time ts, before the record is appended. When the clock went back,
// that is the newest file. A marker holds it and the id of the record.
func logPosition(home string, ts time.Time) string {
	events := filepath.Join(home, "events")
	name := ts.UTC().Format(time.DateOnly) + ".jsonl"
	if entries, err := os.ReadDir(events); err == nil {
		for _, e := range entries {
			if dailyFile(e.Name()) {
				name = max(name, e.Name())
			}
		}
	}
	var size int64
	if info, err := os.Stat(filepath.Join(events, name)); err == nil {
		size = info.Size()
	}
	return name + " " + strconv.FormatInt(size, 10)
}

func dailyFile(name string) bool {
	day, ok := strings.CutSuffix(name, ".jsonl")
	_, err := time.Parse(time.DateOnly, day)
	return ok && err == nil
}

// redirectReported reports whether the event log holds the env_redirect record
// that marker names, at its position. Everything else, a marker or a log that
// cannot be read included, is not reported.
func redirectReported(home, marker string) bool {
	info, err := os.Lstat(marker)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxMarkerSize {
		return false
	}
	raw, err := os.ReadFile(marker) //nolint:gosec // G304: a digest-named file under the registration home.
	if err != nil {
		return false
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 3 || !dailyFile(fields[0]) {
		return false
	}
	offset, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || offset < 0 {
		return false
	}
	name, id := fields[0], fields[2]
	events, err := os.OpenRoot(filepath.Join(home, "events")) // the name is the marker's: nothing outside is opened
	if err != nil {
		return false
	}
	defer func() { _ = events.Close() }()
	if info, err := events.Stat(name); err != nil || !info.Mode().IsRegular() {
		return false
	}
	f, err := events.Open(name)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	window, err := io.ReadAll(io.NewSectionReader(f, offset, redirectWindow))
	if err != nil {
		return false
	}
	for line := range bytes.Lines(window) {
		var rec event.Record
		if !bytes.Contains(line, []byte(id)) || json.Unmarshal(line, &rec) != nil || rec.ID != id {
			continue
		}
		return rec.Type == string(event.TypeTamperDetected) && rec.Tamper != nil &&
			slices.ContainsFunc(rec.Tamper.Findings, func(f schema.TamperFinding) bool { return f.State == redirectState })
	}
	return false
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
