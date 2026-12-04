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
func saveDedup(ctx context.Context, home, key string, rec dedupRecord) error {
	if key == "" {
		return nil
	}
	lock, err := fslock.Acquire(ctx, filepath.Join(home, "events", ".lock"), fslock.Options{})
	if err != nil {
		return err
	}
	err = writeState(ctx, filepath.Join(home, "state", "dedup", key), rec)
	return errors.Join(err, lock.Release())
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
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return errors.New("state not writable")
	}
	return nil
}
