// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/secruna/secruna/internal/guard/grants"
	"github.com/secruna/secruna/internal/platform/fslock"
)

// The result, not rendered bytes, permits each native event to render its own answer.
type dedupRecord struct {
	CreatedAt   time.Time `json:"created_at"`
	Result      Result    `json:"result"`
	RuleID      string    `json:"rule_id"`
	EventID     string    `json:"event_id"`
	Fingerprint string    `json:"action_fingerprint,omitempty"` // for decidedBy; absent in older records
	// SessionID and InputSHA256 are what inputMismatch compares; absent in older records.
	SessionID   string `json:"session_id,omitempty"`
	InputSHA256 string `json:"input_sha256,omitempty"`
}

func dedupKey(client, toolID, event, generation, input string) string {
	if toolID == "" {
		if client != "cursor" || generation == "" {
			return ""
		}
		toolID = generation + conversationDigest(input)
	}
	return conversationDigest(client + toolID + event)[:32]
}

func loadDedup(ctx context.Context, home, key string, now time.Time) (dedupRecord, bool, error) {
	rec, fresh, err := loadLogged(ctx, home, key, now)
	if err == nil && rec.EventID != "" && !rec.replayable() {
		return rec, false, errors.New("invalid duplicate record")
	}
	return rec, fresh, err
}

// replayable reports whether the hook can have stored rec as a decision: it names its rule, the
// outcome can carry the resolution (§3.1), and a refusal that waits for a grant names its decision.
func (rec dedupRecord) replayable() bool {
	return rec.RuleID != "" && slices.Contains(OutcomeResolutions(rec.Result.Outcome), rec.Result.Resolution) &&
		(rec.Result.Outcome != DenyGrantNeeded || grants.ValidDecisionID(rec.Result.DecisionID))
}

// loadLogged is loadDedup for a post-execution event, whose record names the guard.outcome
// already appended and has no result, because the event answers nothing.
func loadLogged(ctx context.Context, home, key string, now time.Time) (dedupRecord, bool, error) {
	var rec dedupRecord
	if key == "" {
		return rec, false, nil
	}
	present, err := readState(ctx, filepath.Join(home, "state", "dedup", key), &rec)
	if err != nil || !present {
		return rec, false, err
	}
	if !validDecisionID(rec.EventID) {
		return rec, false, errors.New("invalid duplicate record")
	}
	age := now.Sub(rec.CreatedAt)
	return rec, age >= 0 && age < 10*time.Second, nil
}

// The per-key lock held by the pipeline serialises duplicate processes through evaluation
// and append; publication is separately protected by the shared event-log lock (§4 rule 6).
// The record is written and fsynced before that lock is taken; only the rename runs under it,
// so the shared lock is never held for an fsync (NFR-3.5).
func saveDedup(ctx context.Context, home, key string, rec dedupRecord, lockOptions fslock.Options) error {
	if key == "" {
		return nil
	}
	return writeStateLocked(ctx, filepath.Join(home, "state", "dedup", key), rec, filepath.Join(home, "events", ".lock"), lockOptions)
}

// dedupPruneBatch bounds the names one maintenance run examines.
const dedupPruneBatch = 1024

// pruneDedup removes duplicate records, their lock files and stray temporary
// files older than one hour (§4 rule 6), so state/dedup stays bounded while no
// sync process prunes it. A duplicate arrives within seconds of its first
// delivery, so an hour-old lock file is no longer contended.
func pruneDedup(gate *writeGate, home string, now time.Time) {
	dir := filepath.Join(home, "state", "dedup")
	f, err := os.Open(dir) //nolint:gosec // G304: a designed local state path.
	if err != nil {
		return
	}
	entries, _ := f.ReadDir(dedupPruneBatch)
	_ = f.Close()
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || now.Sub(info.ModTime()) < time.Hour {
			continue
		}
		if gate.write(func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return os.Remove(filepath.Join(dir, e.Name()))
		}) != nil && gate.ctx.Err() != nil {
			return
		}
	}
}

func readState(ctx context.Context, path string, v any) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	f, err := os.Open(path) //nolint:gosec // G304: callers supply designed local state paths only.
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, errors.New("state unreadable")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return false, errors.New("invalid state file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 || json.Unmarshal(raw, v) != nil {
		return false, errors.New("invalid state file")
	}
	return true, nil
}

func writeState(ctx context.Context, path string, v any) error {
	return writeStateLocked(ctx, path, v, "", fslock.Options{})
}

// writeStateLocked stages and fsyncs before taking the optional publication lock.
func writeStateLocked(ctx context.Context, path string, v any, lockPath string, lockOptions fslock.Options) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return errors.New("state not writable")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return errors.New("state not writable")
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, werr := f.Write(raw)
	err = errors.Join(werr, f.Sync(), f.Close())
	if err == nil && lockPath != "" {
		lock, lockErr := fslock.Acquire(ctx, lockPath, lockOptions)
		if lockErr != nil {
			return lockErr
		}
		defer func() { err = errors.Join(err, lock.Release()) }()
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return errors.New("state not writable")
	}
	return nil
}
