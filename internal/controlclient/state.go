// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

func boundedJSON(data []byte, maxDepth int) bool {
	depth := 0
	quoted, escaped := false, false
	for _, b := range data {
		if quoted {
			if escaped {
				escaped = false
			} else if b == '\\' {
				escaped = true
			} else if b == '"' {
				quoted = false
			}
			continue
		}
		switch b {
		case '"':
			quoted = true
		case '{', '[':
			depth++
			if depth > maxDepth {
				return false
			}
		case '}', ']':
			depth--
		}
	}
	return depth == 0 && !quoted
}

func readState(ctx context.Context, home, name string, optional bool) (map[string]json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(home)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("controlclient: state root unavailable: %w", os.ErrNotExist)
	}
	if err != nil {
		return nil, errors.New("controlclient: state root unavailable")
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(name)
	if optional && errors.Is(err, os.ErrNotExist) {
		return map[string]json.RawMessage{}, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("controlclient: state unavailable: %w", os.ErrNotExist)
	}
	if err != nil {
		return nil, errors.New("controlclient: state unavailable")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("controlclient: invalid state file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, (64<<10)+1))
	if err != nil || len(raw) > 64<<10 || !boundedJSON(raw, 32) {
		return nil, errors.New("controlclient: invalid state")
	}
	var state map[string]json.RawMessage
	if json.Unmarshal(raw, &state) != nil || state == nil {
		return nil, errors.New("controlclient: invalid state")
	}
	return state, nil
}

func validDeviceID(id string) bool {
	return regexp.MustCompile(`^dev_[0-7][0-9a-hjkmnp-tv-z]{25}$`).MatchString(id) && id != "dev_00000000000000000000000000"
}

// revokedState reports whether device.json records a revocation; a revoked_at that is not a time is an error.
func revokedState(device map[string]json.RawMessage) (bool, error) {
	raw, ok := device["revoked_at"]
	if !ok || string(raw) == "null" {
		return false, nil
	}
	var at string
	if json.Unmarshal(raw, &at) != nil {
		return false, errors.New("controlclient: invalid revocation state")
	}
	if _, err := time.Parse(time.RFC3339Nano, at); err != nil {
		return false, errors.New("controlclient: invalid revocation state")
	}
	return true, nil
}

// ReadRevocation returns the device id of home's enrolment and whether Control revoked it (guard-runtime §14.3).
// A record that cannot be read or is invalid is an error, never "not revoked".
func ReadRevocation(ctx context.Context, home string) (deviceID string, revoked bool, err error) {
	device, err := readState(ctx, home, "control/device.json", false)
	if err != nil {
		return "", false, err
	}
	if json.Unmarshal(device["device_id"], &deviceID) != nil || !validDeviceID(deviceID) {
		return "", false, errors.New("controlclient: invalid device identifier")
	}
	if revoked, err = revokedState(device); err != nil {
		return "", false, err
	}
	return deviceID, revoked, nil
}

// LastScanUpload is the outcome of the latest scan upload attempt, kept in state/scan-upload.json for
// secruna status and the device-state report (ADR 0033 item 4): its time (RFC 3339, UTC), the scn_ id Control
// stored it under (sent only) and its status: sent, queued or failed.
type LastScanUpload struct {
	At     string `json:"at"`
	ID     string `json:"id,omitempty"`
	Status string `json:"status"`
}

const scanUploadFile = "state/scan-upload.json"

func (u LastScanUpload) valid() bool {
	_, err := time.Parse(time.RFC3339, u.At)
	return err == nil && (u.Status == "sent" || u.Status == "queued" || u.Status == "failed") &&
		(u.ID == "" || regexp.MustCompile(`^scn_[0-7][0-9a-hjkmnp-tv-z]{25}$`).MatchString(u.ID))
}

// RecordScanUpload replaces the last scan upload of home. An attempt that was not sent keeps the last sent upload
// beside it, and is refused when that one cannot be read; a sent upload replaces the whole record.
func RecordScanUpload(ctx context.Context, home string, u LastScanUpload) error {
	if !u.valid() {
		return errors.New("controlclient: invalid scan upload record")
	}
	if err := os.MkdirAll(filepath.Join(home, "state"), 0o700); err != nil {
		return errors.New("controlclient: state directory unavailable")
	}
	record := ScanUploads{Last: &u}
	if u.Status != "sent" {
		held, err := ReadScanUploads(ctx, home)
		if err != nil {
			return err
		}
		record.LastSent = held.Sent()
	}
	data, err := json.Marshal(record)
	if err != nil {
		return errors.New("controlclient: invalid state update")
	}
	return writeFile(ctx, home, scanUploadFile, data)
}

// ScanUploads is the content of state/scan-upload.json: the last upload attempt and, when that attempt was not
// sent, the last sent upload before it.
type ScanUploads struct {
	Last     *LastScanUpload `json:"last"`
	LastSent *LastScanUpload `json:"last_sent,omitempty"`
}

// Sent is the last upload that Control stored; nil when none is recorded.
func (u ScanUploads) Sent() *LastScanUpload {
	if u.Last != nil && u.Last.Status == "sent" {
		return u.Last
	}
	return u.LastSent
}

// ReadScanUploads returns the scan uploads of home; none when none was recorded. A record that cannot be read or
// is invalid is an error, never "no upload".
func ReadScanUploads(ctx context.Context, home string) (ScanUploads, error) {
	state, err := readState(ctx, home, scanUploadFile, true)
	if err != nil {
		return ScanUploads{}, err
	}
	var u ScanUploads
	for member, to := range map[string]**LastScanUpload{"last": &u.Last, "last_sent": &u.LastSent} {
		raw, ok := state[member]
		if !ok {
			continue
		}
		if json.Unmarshal(raw, to) != nil || *to == nil || !(*to).valid() {
			return ScanUploads{}, errors.New("controlclient: invalid scan upload record")
		}
	}
	if u.LastSent != nil && (u.Last == nil || u.LastSent.Status != "sent") {
		return ScanUploads{}, errors.New("controlclient: invalid scan upload record")
	}
	if u.Last != nil && u.Last.Status == "sent" {
		u.LastSent = nil // the last attempt is the last sent upload
	}
	return u, nil
}

// SyncSummary is what secruna status shows of state/sync.json: the time of the last sync run and the upload
// cursor of the event log.
type SyncSummary struct {
	LastSyncAt         string
	UploadedThroughSeq int64
}

// ReadSyncSummary reads the sync summary of home; an absent state/sync.json is the zero summary.
func ReadSyncSummary(ctx context.Context, home string) (SyncSummary, error) {
	st, err := loadSync(ctx, home)
	if err != nil {
		return SyncSummary{}, err
	}
	if st.LastSyncAt != "" {
		if _, err := time.Parse(time.RFC3339Nano, st.LastSyncAt); err != nil {
			return SyncSummary{}, errors.New("controlclient: invalid sync time")
		}
	}
	if st.UploadedThroughSeq < 0 {
		return SyncSummary{}, errors.New("controlclient: invalid upload sequence")
	}
	return SyncSummary{LastSyncAt: st.LastSyncAt, UploadedThroughSeq: st.UploadedThroughSeq}, nil
}

func updateState(ctx context.Context, home, name, member string, value any, optional bool) error {
	state, err := readState(ctx, home, name, optional)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return errors.New("controlclient: invalid state update")
	}
	state[member] = raw
	data, err := json.Marshal(state)
	if err != nil || len(data) > 64<<10 {
		return errors.New("controlclient: state update too large")
	}
	// writeFile uses a per-write name: a file abandoned by a crash or held by a
	// concurrent writer must not block later revocation or clock-offset updates.
	return writeFile(ctx, home, name, data)
}
