// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package grants

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Validity is the lifetime of a pending decision and of a grant (FR-3.10, SEC-29).
const Validity = 300 * time.Second

// Retention is how long a consumed grant is kept for guard log, counted from its approval,
// before it is pruned.
const Retention = 7 * 24 * time.Hour

// The event types this package reports (guard-runtime §8.3).
const (
	EventCreated  = "guard.grant.created"
	EventConsumed = "guard.grant.consumed"
	EventExpired  = "guard.grant.expired"
)

// Errors of Pending and Approve.
var (
	ErrNoPending = errors.New("grants: no pending decision")
	ErrExpired   = errors.New("grants: pending decision expired")
)

// crockford is the lower-case Crockford base32 alphabet (conventions §3).
const crockford = "0123456789abcdefghjkmnpqrstvwxyz"

// Record is a pending decision (pending/<d_id>.json) or a grant (granted/<grant_key>.json) of
// guard-runtime §12.2. Summary is redacted by the writer.
type Record struct {
	DecisionRef       string    `json:"decision_ref"`
	GrantKey          string    `json:"grant_key"`
	ActionFingerprint string    `json:"action_fingerprint"`
	RuleID            string    `json:"rule_id"`
	Reason            string    `json:"reason,omitempty"`
	Client            string    `json:"client,omitempty"`
	NativeTool        string    `json:"native_tool,omitempty"`
	Kind              string    `json:"kind,omitempty"`
	Summary           string    `json:"summary,omitempty"`
	CWD               string    `json:"cwd,omitempty"`
	RepoRemote        string    `json:"repo_remote,omitempty"`
	SessionMode       string    `json:"session_mode,omitempty"`
	EventID           string    `json:"event_id,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	ApprovedAt        time.Time `json:"approved_at,omitzero"`
	GrantExpiresAt    time.Time `json:"grant_expires_at,omitzero"`
	ApprovedVia       string    `json:"approved_via,omitempty"`
}

// EventFunc records one event of type typ about rec; an error fails the operation closed.
type EventFunc func(ctx context.Context, typ string, rec Record) error

// Store is the store of pending decisions and grants under Home/state/grants. Without a Home or
// a Now every operation is an error.
type Store struct {
	Home string           // required: $SECRUNA_HOME, absolute
	Now  func() time.Time // required
	Rand io.Reader        // nil: crypto/rand
	Log  EventFunc        // nil: no events are recorded
}

// Key is the grant key of fingerprint F and deciding rule R: hex(sha256(F "\n" R))[:32].
func Key(fingerprint, ruleID string) string {
	sum := sha256.Sum256([]byte(fingerprint + "\n" + ruleID))
	return hex.EncodeToString(sum[:])[:32]
}

// ValidDecisionID reports whether s is "d_" and 6 lower-case Crockford base32 characters.
func ValidDecisionID(s string) bool {
	return len(s) == 8 && strings.HasPrefix(s, "d_") && strings.Trim(s[2:], crockford) == ""
}

// validEventID reports whether s is safe as a part of a file name.
func validEventID(s string) bool {
	return s != "" && len(s) <= 64 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789_") == ""
}

// usable refuses a store that lacks a required member.
func (s Store) usable() error {
	if s.Home == "" || s.Now == nil {
		return errors.New("grants: the store needs a home and a clock")
	}
	return nil
}

func (s Store) dir(name string) string { return filepath.Join(s.Home, "state", "grants", name) }

func (s Store) log(ctx context.Context, typ string, rec Record) error {
	if s.Log == nil {
		return nil
	}
	if err := s.Log(ctx, typ, rec); err != nil {
		return fmt.Errorf("grants: record event: %w", err)
	}
	return nil
}

// CreatePending writes a pending decision for rec, which must carry the fingerprint and the rule
// id, under a new d_id (6 base32 characters of 4 bytes of the random source) and returns it. The
// file is linked into place, so an existing decision is never overwritten; a collision draws a
// new id, at most 8 times.
func (s Store) CreatePending(ctx context.Context, rec Record) (string, error) {
	if err := s.usable(); err != nil {
		return "", err
	}
	if rec.ActionFingerprint == "" || rec.RuleID == "" {
		return "", errors.New("grants: a pending decision needs a fingerprint and a rule id")
	}
	src := s.Rand
	if src == nil {
		src = rand.Reader
	}
	now := s.Now().UTC()
	rec.GrantKey = Key(rec.ActionFingerprint, rec.RuleID)
	rec.CreatedAt, rec.ExpiresAt = now, now.Add(Validity)
	rec.ApprovedAt, rec.GrantExpiresAt, rec.ApprovedVia = time.Time{}, time.Time{}, ""
	for range 8 {
		var raw [4]byte
		if _, err := io.ReadFull(src, raw[:]); err != nil {
			return "", fmt.Errorf("grants: random source: %w", err)
		}
		rec.DecisionRef = "d_" + base32.NewEncoding(crockford).EncodeToString(raw[:])[:6]
		err := write(ctx, filepath.Join(s.dir("pending"), rec.DecisionRef+".json"), rec, false)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		return rec.DecisionRef, s.log(ctx, EventCreated, rec)
	}
	return "", errors.New("grants: no free decision id")
}

// Consume consumes the unexpired grant of fingerprint and ruleID by an atomic rename into
// consumed/; false when there is none or a concurrent caller consumed it first. An unreadable
// grant, and a failure to record the event, are errors: the caller must not allow.
func (s Store) Consume(ctx context.Context, fingerprint, ruleID, eventID string) (bool, error) {
	if err := s.usable(); err != nil {
		return false, err
	}
	if !validEventID(eventID) {
		return false, errors.New("grants: invalid event id")
	}
	key := Key(fingerprint, ruleID)
	path := filepath.Join(s.dir("granted"), key+".json")
	rec, err := read(ctx, path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if rec.ActionFingerprint != fingerprint || rec.RuleID != ruleID || !s.Now().Before(rec.GrantExpiresAt) {
		return false, nil
	}
	if err := makeDir(s.dir("consumed")); err != nil {
		return false, err
	}
	// Of concurrent renames of one file exactly one succeeds; the others find no source.
	if err := os.Rename(path, filepath.Join(s.dir("consumed"), key+"."+eventID+".json")); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, errors.New("grants: grant not consumed")
	}
	if err := s.log(ctx, EventConsumed, rec); err != nil {
		return false, err
	}
	return true, nil
}

// Pending loads the pending decision did. An expired one is deleted, reported as EventExpired
// and returned as ErrExpired; an absent one is ErrNoPending.
func (s Store) Pending(ctx context.Context, did string) (Record, error) {
	if err := s.usable(); err != nil {
		return Record{}, err
	}
	if !ValidDecisionID(did) {
		return Record{}, ErrNoPending
	}
	path := filepath.Join(s.dir("pending"), did+".json")
	rec, err := read(ctx, path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Record{}, ErrNoPending
	case err != nil:
		return Record{}, err
	case rec.DecisionRef != did || rec.ActionFingerprint == "" || rec.RuleID == "" || rec.CreatedAt.After(s.Now()):
		return Record{}, errors.New("grants: invalid pending decision")
	}
	rec.ExpiresAt = pendingExpiry(rec)
	if !s.Now().Before(rec.ExpiresAt) {
		return Record{}, s.expire(ctx, path, rec)
	}
	return rec, nil
}

// pendingExpiry is the end of the pending decision rec: its expires_at, but never later than
// Validity after its creation, whatever the file says. An absent creation time has expired.
func pendingExpiry(rec Record) time.Time {
	if limit := rec.CreatedAt.Add(Validity); rec.ExpiresAt.After(limit) {
		return limit
	}
	return rec.ExpiresAt
}

// expire deletes the expired record at path and reports it; it returns ErrExpired.
func (s Store) expire(ctx context.Context, path string, rec Record) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.New("grants: store not writable")
	}
	if err := s.log(ctx, EventExpired, rec); err != nil {
		return err
	}
	return ErrExpired
}

// Approve turns the pending decision rec into a grant valid for Validity. It first claims the
// pending file by an atomic rename into consumed/, so that of two approvals of one decision
// only one writes a grant; the other is ErrNoPending. A decision that expired meanwhile is
// ErrExpired. The grant's path is derived from the fingerprint and the rule, never from the
// recorded key.
func (s Store) Approve(ctx context.Context, rec Record) error {
	if err := s.usable(); err != nil {
		return err
	}
	if !ValidDecisionID(rec.DecisionRef) || rec.ActionFingerprint == "" || rec.RuleID == "" {
		return errors.New("grants: invalid pending decision")
	}
	pendingPath := filepath.Join(s.dir("pending"), rec.DecisionRef+".json")
	now := s.Now().UTC()
	if !now.Before(pendingExpiry(rec)) {
		return s.expire(ctx, pendingPath, rec)
	}
	if err := makeDir(s.dir("consumed")); err != nil {
		return err
	}
	// A claim left behind by a crash is pruned with the consumed grants.
	claim := filepath.Join(s.dir("consumed"), rec.DecisionRef+".approving.json")
	if err := os.Rename(pendingPath, claim); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ErrNoPending
		}
		return errors.New("grants: store not writable")
	}
	rec.GrantKey = Key(rec.ActionFingerprint, rec.RuleID)
	rec.ApprovedAt, rec.GrantExpiresAt, rec.ApprovedVia = now, now.Add(Validity), "tty"
	if err := write(ctx, filepath.Join(s.dir("granted"), rec.GrantKey+".json"), rec, true); err != nil {
		return err
	}
	if err := os.Remove(claim); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.New("grants: store not writable")
	}
	return nil
}

// Prune deletes expired pending decisions and grants, reporting each as EventExpired, and
// consumed grants older than Retention. It continues past a failure and returns the first; a
// record that cannot be read is kept.
func (s Store) Prune(ctx context.Context) error {
	if err := s.usable(); err != nil {
		return err
	}
	now := s.Now()
	var first error
	keep := func(err error) {
		if first == nil && err != nil && !errors.Is(err, ErrExpired) {
			first = err
		}
	}
	for _, name := range []string{"pending", "granted", "consumed"} {
		entries, err := os.ReadDir(s.dir(name))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			keep(errors.New("grants: store not readable"))
		}
		for _, e := range entries {
			if err := ctx.Err(); err != nil {
				keep(err)
				return first
			}
			path := filepath.Join(s.dir(name), e.Name())
			if !strings.HasSuffix(e.Name(), ".json") || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			if name == "consumed" {
				keep(pruneConsumed(ctx, path, now))
				continue
			}
			rec, err := read(ctx, path)
			if errors.Is(err, fs.ErrNotExist) { // consumed, approved or pruned meanwhile
				continue
			}
			if err != nil {
				keep(err)
				continue
			}
			expiry := pendingExpiry(rec)
			if name == "granted" {
				expiry = rec.GrantExpiresAt
			}
			if !now.Before(expiry) {
				keep(s.expire(ctx, path, rec))
			}
		}
	}
	return first
}

// pruneConsumed deletes the consumed grant at path when Retention has passed since its approval;
// for a claim that a crash left behind, since its creation. A record without a usable time, or
// with one in the future, is judged by the modification time of its file.
func pruneConsumed(ctx context.Context, path string, now time.Time) error {
	rec, err := read(ctx, path)
	since := rec.ApprovedAt
	if since.IsZero() {
		since = rec.CreatedAt
	}
	if err != nil || since.IsZero() || since.After(now) {
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return errors.New("grants: store not readable")
		}
		since = info.ModTime()
	}
	if now.Sub(since) <= Retention {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.New("grants: store not writable")
	}
	return nil
}
