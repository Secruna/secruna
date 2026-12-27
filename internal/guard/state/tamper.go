// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
)

// TamperSchema is the schema member of state/tamper.json.
const TamperSchema = "secruna.tamper/v1"

// maxTamperFile bounds state/tamper.json; it holds one record per manifest file at most.
const maxTamperFile = 256 << 10

// ErrTamperStore is returned when state/tamper.json is invalid or cannot be written.
var ErrTamperStore = errors.New("state: state/tamper.json is unreadable, invalid or not writable")

// TamperState is state/tamper.json, the tamper check's own memory (guard-runtime §10.4).
type TamperState struct {
	Schema string `json:"schema"`
	// LastCheckAt is when the check last ran; the hook runs it at most every 10 minutes.
	LastCheckAt time.Time `json:"last_check_at,omitzero"`
	// LastDigest is findings_digest of the last check with findings; "" after a clean check.
	LastDigest string `json:"last_digest,omitempty"`
	// LastEventAt is when the last guard.tamper.detected was appended.
	LastEventAt time.Time `json:"last_event_at,omitzero"`
	// ResolvedAt is when the findings became empty after a non-empty digest.
	ResolvedAt time.Time `json:"resolved_at,omitzero"`
	// Accepted are the files edited outside Guard whose owned entries were intact (step 1.4),
	// files with only a new mtime (step 1.3), and the binary after a confirmed upgrade (step 5).
	Accepted []AcceptedChange `json:"accepted_changes,omitempty"`
	// HookSettings contains settings checked independently for hook-disabling flags.
	HookSettings []HookSetting `json:"hook_settings,omitempty"`
	// Log is the stamp of the last log check (step 4) that found no truncation.
	Log LogStamp `json:"log,omitzero"`
}

// LogStamp is the size and nanosecond mtime of chain-head.json and of the daily file it names
// when a check found that file's last record at or after the head. Any change of either file
// invalidates it.
type LogStamp struct {
	HeadSize    int64  `json:"head_size"`
	HeadMtimeNS int64  `json:"head_mtime_ns"`
	File        string `json:"file"`
	FileSize    int64  `json:"file_size"`
	FileMtimeNS int64  `json:"file_mtime_ns"`
}

// AcceptedChange is a file state that the check accepted as unchanged for Guard. It holds
// only while the manifest still names BaseSHA256 for the path.
type AcceptedChange struct {
	Path       string `json:"path"`
	BaseSHA256 string `json:"base_sha256"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	MtimeNS    int64  `json:"mtime_ns"`
}

// HookSetting is a successfully parsed settings file with no hook-disabling flag.
// A changed size or nanosecond mtime invalidates the shortcut on the next check.
type HookSetting struct {
	Client  string `json:"client"`
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	MtimeNS int64  `json:"mtime_ns"`
}

func tamperPath(home string) string { return filepath.Join(home, "state", "tamper.json") }

// LoadTamper reads $SECRUNA_HOME/state/tamper.json. An absent file is the zero state; an
// invalid one is the zero state and ErrTamperStore, so that a caller that goes on trusts no
// accepted change of it. LastCheckAt is the later of the member and the file's mtime, which
// TouchTamper sets.
func LoadTamper(ctx context.Context, home string) (TamperState, error) {
	zero := TamperState{Schema: TamperSchema}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	f, err := os.Open(tamperPath(home))
	if errors.Is(err, os.ErrNotExist) {
		return zero, nil
	} else if err != nil {
		return zero, ErrTamperStore
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxTamperFile {
		return zero, ErrTamperStore
	}
	data := make([]byte, info.Size()) // one read: the hook's budget counts system calls
	if _, err := io.ReadFull(f, data); err != nil {
		return zero, ErrTamperStore
	}
	var st TamperState
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&st) != nil || dec.Decode(&struct{}{}) != io.EOF || st.Schema != TamperSchema {
		return zero, ErrTamperStore
	}
	if m := info.ModTime().UTC(); m.After(st.LastCheckAt) {
		st.LastCheckAt = m
	}
	return st, nil
}

// SaveTamper replaces $SECRUNA_HOME/state/tamper.json with mode 0600 and its mtime set to
// st.LastCheckAt. It does not fsync: a lost update only makes the next check run again and
// re-read the files it had accepted.
func SaveTamper(ctx context.Context, home string, st TamperState) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st.Schema = TamperSchema
	data, err := json.Marshal(st)
	if err != nil {
		return ErrTamperStore
	}
	f, err := os.CreateTemp(filepath.Dir(tamperPath(home)), ".tamper-")
	if err != nil {
		return ErrTamperStore
	}
	_, werr := f.Write(data)
	if errors.Join(werr, f.Close(), os.Chtimes(f.Name(), st.LastCheckAt, st.LastCheckAt), os.Rename(f.Name(), tamperPath(home))) != nil {
		_ = os.Remove(f.Name())
		return ErrTamperStore
	}
	return nil
}

// LockTamper takes state/tamper.lock, which serialises the checks that write tamper.json, and
// returns its release.
func LockTamper(ctx context.Context, home string, opt fslock.Options) (func(), error) {
	lock, err := fslock.Acquire(ctx, filepath.Join(home, "state", "tamper.lock"), opt)
	if err != nil {
		return nil, fmt.Errorf("state: tamper state busy: %w", err)
	}
	return func() { _ = lock.Release() }, nil
}

// TouchTamper records a check at the time at without rewriting the file: a hook check that
// changed nothing else costs one system call here (guard-runtime §10.4, 0.2 ms).
func TouchTamper(ctx context.Context, home string, at time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if os.Chtimes(tamperPath(home), at, at) != nil {
		return ErrTamperStore
	}
	return nil
}
