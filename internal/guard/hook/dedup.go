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
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
)

// The result, not rendered bytes, permits each native event to render its own answer.
type dedupRecord struct {
	CreatedAt time.Time `json:"created_at"`
	Result    Result    `json:"result"`
	RuleID    string    `json:"rule_id"`
	EventID   string    `json:"event_id"`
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
	var rec dedupRecord
	if key == "" {
		return rec, false, nil
	}
	present, err := readState(ctx, filepath.Join(home, "state", "dedup", key), &rec)
	if err != nil || !present {
		return rec, false, err
	}
	age := now.Sub(rec.CreatedAt)
	if len(OutcomeResolutions(rec.Result.Outcome)) == 0 || !validDecisionID(rec.EventID) {
		return rec, false, errors.New("invalid duplicate record")
	}
	return rec, age >= 0 && age < 10*time.Second, nil
}

// The per-key lock held by the pipeline serialises duplicate processes through evaluation
// and append; publication is separately protected by the shared event-log lock (§4 rule 6).
// The record is written and fsynced before that lock is taken; only the rename runs under it,
// so the shared lock is never held for an fsync (NFR-3.5).
func saveDedup(ctx context.Context, home, key string, rec dedupRecord) error {
	if key == "" {
		return nil
	}
	path := filepath.Join(home, "state", "dedup", key)
	tmp, err := stageState(ctx, path, rec)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp) }()
	lock, err := fslock.Acquire(ctx, filepath.Join(home, "events", ".lock"), fslock.Options{})
	if err != nil {
		return err
	}
	err = os.Rename(tmp, path)
	if err != nil {
		err = errors.New("state not writable")
	}
	return errors.Join(err, lock.Release())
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
	tmp, err := stageState(ctx, path, v)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp) }()
	if err := os.Rename(tmp, path); err != nil {
		return errors.New("state not writable")
	}
	return nil
}

// stageState writes v as JSON to a fsynced temporary file beside path and returns its name; the
// caller renames it over path and removes it when the rename did not happen.
func stageState(ctx context.Context, path string, v any) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", errors.New("state not writable")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return "", errors.New("state not writable")
	}
	_, werr := f.Write(raw)
	if err := errors.Join(werr, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(f.Name())
		return "", errors.New("state not writable")
	}
	return f.Name(), nil
}
