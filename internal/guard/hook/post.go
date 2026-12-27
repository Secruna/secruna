// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"github.com/secruna/secruna/internal/guard/adapters/claudecode"
	"github.com/secruna/secruna/internal/guard/adapters/codex"
	"github.com/secruna/secruna/internal/guard/adapters/cursor"
	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// postOutcome appends the guard.outcome of a post-execution event; o always names a rule
// (NFR-0.11). It returns the id of the record.
func postOutcome(ctx context.Context, appendRecord func(context.Context, event.Record) error, env event.Envelope, call event.Call, o event.Outcome) (string, error) {
	rec, err := event.NewOutcome(env, call, o)
	if err == nil {
		err = appendRecord(ctx, rec)
	}
	return rec.ID, err
}

// inputMismatch compares the input of an executed call with the one its permission event
// decided (§4 rule 7). It returns nil when they are equal or when no record of the same session
// and tool_use_id tells: a Cursor call without that id is found by its input alone (decidedBy).
// The inputs are compared and not the fingerprints, which also bind the working directory and
// the session mode, and those may change while the tool runs. A record that cannot be read is
// an error. Like decidedBy, it does not depend on the age of the record.
func inputMismatch(ctx context.Context, home string, p decoded, a action.Action) (*schema.InputMismatch, error) {
	permission := claudecode.EventPreToolUse // Codex names its event the same
	if p.cursorPost != nil {
		permission = cursor.EventPreToolUse
	}
	if p.toolUseID == "" {
		return nil, nil
	}
	var rec dedupRecord
	key := dedupKey(p.resolveClient, p.toolUseID, permission, "", "")
	if present, err := readState(ctx, filepath.Join(home, "state", "dedup", key), &rec); err != nil || !present {
		return nil, err
	}
	if rec.InputSHA256 == "" || rec.SessionID != a.Session.ID || rec.InputSHA256 == a.InputSHA256 {
		return nil, nil
	}
	return &schema.InputMismatch{DecisionEventID: rec.EventID, EvaluatedFingerprint: rec.Fingerprint, ExecutedFingerprint: a.Fingerprint}, nil
}

type localGrants struct {
	home string
	now  func() time.Time
}

type grantRecord struct {
	DecisionRef    string    `json:"decision_ref"`
	GrantKey       string    `json:"grant_key"`
	Fingerprint    string    `json:"action_fingerprint"`
	RuleID         string    `json:"rule_id"`
	EventID        string    `json:"event_id"`
	CreatedAt      time.Time `json:"created_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	GrantExpiresAt time.Time `json:"grant_expires_at,omitempty"`
}

func (g localGrants) Consume(ctx context.Context, ref GrantRef) (bool, error) {
	var rec grantRecord
	path := filepath.Join(g.home, "state", "grants", "granted", ref.Key+".json")
	present, err := readState(ctx, path, &rec)
	if err != nil || !present {
		return false, err
	}
	if rec.Fingerprint != ref.Fingerprint || rec.RuleID != ref.RuleID || !g.now().Before(rec.GrantExpiresAt) {
		return false, nil
	}
	dir := filepath.Join(g.home, "state", "grants", "consumed")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, errors.New("grant store not writable")
	}
	if err := os.Rename(path, filepath.Join(dir, ref.Key+"."+ref.EventID+".json")); err != nil {
		return false, errors.New("grant not consumed")
	}
	return true, nil
}

func (g localGrants) CreatePending(ctx context.Context, ref GrantRef) (string, error) {
	id := "d_" + randomID(4)[:6]
	now := g.now()
	rec := grantRecord{DecisionRef: id, GrantKey: ref.Key, Fingerprint: ref.Fingerprint, RuleID: ref.RuleID, EventID: ref.EventID, CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	err := writeState(ctx, filepath.Join(g.home, "state", "grants", "pending", id+".json"), rec)
	return id, err
}

// maintenanceFile is the hook's own schedule. state/tamper.json belongs to the checks of guard
// status and sync, which keep the edits they accepted there; the hook only reads it.
const maintenanceFile = "hook-maintenance.json"

// tamperRepeat is when an unchanged finding is recorded again.
const tamperRepeat = 24 * time.Hour

// maintenanceState is state/hook-maintenance.json.
type maintenanceState struct {
	LastCheck    time.Time `json:"last_check_at"`
	RetentionDay string    `json:"retention_day"`
	Digest       string    `json:"last_digest"` // of the last findings; "" after a clean check
	LastEvent    time.Time `json:"last_event_at,omitzero"`
	// Checked is what the last check, or one that was cut off, learnt by hashing.
	Checked    map[string]checkedFile `json:"checked,omitempty"`
	Unreadable bool                   `json:"was_unreadable,omitempty"` // found by a check that was cut off
}

// checkedFile is the result for a file whose size and time differ from the manifest. It holds
// while both stay the same, as an accepted change does.
type checkedFile struct {
	Size    int64  `json:"size"`
	MtimeNS int64  `json:"mtime_ns"`
	State   string `json:"state"` // of fileState
}

// checkSaveBytes is how much a check hashes before it saves its results. A save costs an fsync,
// so the usual edit of a few small files causes none, and one large file fits the time bound.
const checkSaveBytes = 256 << 10

// fileChecks lets a check that is cut off go on in a later hook. Its key is a digest, because
// the paths are not redacted. A nil *fileChecks remembers nothing.
type fileChecks struct {
	known   map[string]checkedFile // of earlier checks, and of this one
	used    map[string]checkedFile // of this check only
	unsaved int64
	save    func(known map[string]checkedFile)
}

func (c *fileChecks) lookup(key string, info os.FileInfo) (string, bool) {
	if c == nil {
		return "", false
	}
	k, ok := c.known[key]
	if !ok || k.Size != info.Size() || k.MtimeNS != info.ModTime().UnixNano() || k.State != "" && k.State != "modified" {
		return "", false
	}
	c.used[key] = k
	return k.State, true
}

func (c *fileChecks) add(key string, info os.FileInfo, st string) {
	if c == nil {
		return
	}
	k := checkedFile{Size: info.Size(), MtimeNS: info.ModTime().UnixNano(), State: st}
	c.known[key], c.used[key] = k, k
	if c.unsaved += k.Size; c.unsaved >= checkSaveBytes {
		c.save(c.known)
		c.unsaved = 0
	}
}

// Maintenance is serialized across hook processes; the output owner separately caps
// its wall time. Every write goes through gate, so the cap never cuts one in half.
func maintenance(gate *writeGate, home string, log *eventlog.Log, envelope func() event.Envelope, now func() time.Time, force bool) {
	if log == nil {
		return
	}
	ctx := gate.ctx
	appendRecord := func(rec event.Record) error {
		return gate.write(func(ctx context.Context) error { return log.Append(ctx, rec) })
	}
	lock, err := fslock.Acquire(ctx, filepath.Join(home, "state", "maintenance.lock"), fslock.Options{Budget: time.Nanosecond, Sleep: func(time.Duration) {}})
	if errors.Is(err, fslock.ErrTimeout) {
		// Another hook holds the lock and does the work. Parallel hooks that fall due together
		// must not each add a record.
		return
	}
	if err != nil {
		if rec, err := event.NewError(envelope(), schema.EventError{Code: "maintenance.lock_unavailable"}); err == nil {
			_ = appendRecord(rec)
		}
		return
	}
	defer func() { _ = lock.Release() }()
	var saved maintenanceState
	var findings []schema.TamperFinding
	if _, err := readState(ctx, filepath.Join(home, "state", maintenanceFile), &saved); err != nil {
		// Discard even partially decoded scheduling fields: corrupt state must not
		// suppress either the manifest check or daily retention.
		saved = maintenanceState{Unreadable: true}
	}
	if saved.Unreadable {
		findings = append(findings, schema.TamperFinding{Client: "secruna", Path: "state/" + maintenanceFile, State: "unreadable"})
	}
	next, stamp := saved, now()
	next.Unreadable = false
	save := func(ctx context.Context, s maintenanceState) error {
		return writeState(ctx, filepath.Join(home, "state", maintenanceFile), s)
	}
	if force || due(saved.LastCheck, stamp, 10*time.Minute) {
		checks := &fileChecks{known: map[string]checkedFile{}, used: map[string]checkedFile{}, save: func(known map[string]checkedFile) {
			part := saved
			part.LastCheck, part.Checked = time.Time{}, known // still due, also when it was forced
			_ = gate.write(func(ctx context.Context) error { return save(ctx, part) })
		}}
		maps.Copy(checks.known, saved.Checked)
		findings = append(findings, tamperFindings(ctx, home, checks)...)
		if ctx.Err() != nil {
			return // the check was cut off: a later hook goes on with it
		}
		next.LastCheck, next.Checked = stamp, nil
		if len(checks.used) > 0 {
			next.Checked = checks.used
		}
		next.Digest = ""
		if len(findings) > 0 {
			raw, err := json.Marshal(findings)
			if err != nil {
				return
			}
			next.Digest = conversationDigest(string(raw))
			if next.Digest != saved.Digest || due(saved.LastEvent, stamp, tamperRepeat) {
				rec, err := event.NewTamperDetected(envelope(), schema.Tamper{Trigger: "hook", Findings: findings})
				if err != nil {
					return
				}
				next.LastEvent = stamp
				if gate.write(func(ctx context.Context) error {
					if err := log.Append(ctx, rec); err != nil {
						return err
					}
					// Saved with the record, even past the time bound: without the note a later
					// hook adds the same record again. A failure is tried again below.
					_ = save(context.WithoutCancel(ctx), next)
					return nil
				}) != nil {
					return
				}
			}
		}
		pruneDedup(gate, home, stamp)
	}
	day := stamp.UTC().Format("2006-01-02")
	if next.RetentionDay != day {
		if gate.write(func(ctx context.Context) error { _, err := log.Prune(ctx); return err }) != nil {
			return
		}
		next.RetentionDay = day
	}
	if reflect.DeepEqual(next, saved) {
		return
	}
	_ = gate.write(func(ctx context.Context) error { return save(ctx, next) })
}

// due reports whether interval has passed since last. A last in the future, after the clock was
// set back, is due: waiting for the clock to catch up would suspend the check.
func due(last, now time.Time, interval time.Duration) bool {
	return last.IsZero() || now.Before(last) || now.Sub(last) >= interval
}

// tamperFindings compares every file of the manifest with what apply wrote or a check of guard
// status or sync accepted. The order of the findings does not depend on the manifest's. When ctx
// ends, the result is incomplete and the caller must not use it.
func tamperFindings(ctx context.Context, home string, checks *fileChecks) []schema.TamperFinding {
	var manifest struct {
		Schema   string `json:"schema"`
		Installs []struct {
			Client string `json:"client"`
			Files  []struct {
				Path  string `json:"path"`
				Size  int64  `json:"written_size"`
				Mtime int64  `json:"written_mtime_ns"`
				Hash  string `json:"written_sha256"`
			} `json:"files"`
		} `json:"installs"`
	}
	var findings []schema.TamperFinding
	accepted, err := state.LoadTamper(ctx, home)
	if err != nil {
		findings = append(findings, schema.TamperFinding{Client: "secruna", Path: "state/tamper.json", State: "unreadable"})
	}
	present, err := readState(ctx, filepath.Join(home, "state", "applied.json"), &manifest)
	if err != nil || present && manifest.Schema != "secruna.applied/v1" {
		return append(findings, schema.TamperFinding{Client: "secruna", Path: "state/applied.json", State: "unreadable"})
	}
	var changed []schema.TamperFinding
	for _, install := range manifest.Installs {
		client := install.Client
		switch client {
		case claudecode.Client, cursor.Client, codex.Client:
		default:
			client = "secruna" // the event schema knows no other client
		}
		for _, file := range install.Files {
			if st := fileState(ctx, file.Path, file.Size, file.Mtime, file.Hash, accepted.Accepted, checks); st != "" {
				changed = append(changed, schema.TamperFinding{Client: client, Path: file.Path, State: st})
			}
		}
	}
	if len(changed) == 0 {
		return findings
	}
	slices.SortFunc(changed, func(a, b schema.TamperFinding) int {
		return cmp.Or(cmp.Compare(a.Client, b.Client), cmp.Compare(a.Path, b.Path), cmp.Compare(a.State, b.State))
	})
	changed = slices.Compact(changed) // before redaction, which can make two paths equal
	set := secrets.Default()          // built for a finding only: a clean check pays nothing
	for i := range changed {
		changed[i].Path = set.Redact(changed[i].Path, secrets.FormLog)
	}
	return append(findings, changed...)
}

// fileState is the finding state of one manifest file, "" when it is as written or accepted.
// Only a file that must be hashed asks whether ctx has ended, and counts as unreadable then.
func fileState(ctx context.Context, path string, size, mtime int64, hash string, accepted []state.AcceptedChange, checks *fileChecks) string {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "removed"
	case err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20:
		return "unreadable"
	case info.Size() == size && info.ModTime().UnixNano() == mtime:
		return ""
	case slices.ContainsFunc(accepted, func(a state.AcceptedChange) bool {
		return a.Path == path && a.BaseSHA256 == hash && a.Size == info.Size() && a.MtimeNS == info.ModTime().UnixNano()
	}):
		return ""
	}
	key := conversationDigest(path + "\x00" + hash)
	if st, ok := checks.lookup(key, info); ok {
		return st
	}
	if ctx.Err() != nil {
		return "unreadable"
	}
	f, err := os.Open(path) //nolint:gosec // G304: a path of the manifest that apply wrote.
	if err != nil {
		return "unreadable"
	}
	raw, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if cerr := f.Close(); err != nil || cerr != nil || len(raw) > 1<<20 {
		return "unreadable"
	}
	st := ""
	if policy.Digest(raw) != hash {
		st = "modified"
	}
	checks.add(key, info, st)
	return st
}
