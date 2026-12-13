// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Stored is one record of the log as stored: its chain members, time and line.
type Stored struct {
	Seq            int64
	PrevHash, Hash string
	TS             time.Time
	// Size is the bytes the record takes in its daily file, newline included.
	Size int64
	// Line is the stored line without the newline.
	Line []byte
}

// Read returns in order the records with seq > after from the daily files dated on or after
// the UTC date of since (the zero time reads every file). It takes no lock: the log is the upload
// queue (guard-runtime §14.4.1 step 1). A torn last line, with no newline, is not returned; a
// complete line that is not a record, or a line over the record bound, is an error (fail closed).
func Read(ctx context.Context, home string, after int64, since time.Time) ([]Stored, error) {
	files, err := dayFiles(home)
	if err != nil {
		return nil, err
	}

	from := since.UTC().Format(dayLayout) + fileSuffix

	var out []Stored

	for _, name := range files {
		if !since.IsZero() && name < from {
			continue
		}

		if err := ctx.Err(); err != nil {
			return nil, err
		}

		recs, err := readFile(filepath.Join(home, eventsDir, name), after)
		if err != nil {
			return nil, fmt.Errorf("eventlog: read %s: %w", name, err)
		}

		out = append(out, recs...)
	}

	return out, nil
}

// ChainID returns the chain_id of state/chain-head.json of home: the chain the upload names. A head written by
// secruna 0.1.0 to 0.1.2 may name it by 32 hex digits; the upload names that chain by its UUIDv7 form.
func ChainID(home string) (string, error) {
	b, err := os.ReadFile(filepath.Join(home, stateDir, headFile)) //nolint:gosec // G304: the head of the log.

	var h head
	if err == nil {
		err = json.Unmarshal(b, &h)
	}

	if err != nil || h.ChainID == "" {
		return "", errors.New("eventlog: the head names no chain")
	}

	id := canonicalChainID(h.ChainID)
	if id == "" {
		return "", errors.New("eventlog: the head names no valid chain")
	}

	return id, nil
}

func readFile(path string, after int64) ([]Stored, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a daily file of the log, named by dayFiles.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	var out []Stored

	r := bufio.NewReaderSize(f, maxLine)

	for {
		line, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return nil, fmt.Errorf("a line exceeds %d bytes", maxLine)
		}

		if err != nil { // io.EOF: a torn tail, if any, is left to recovery (§8.6)
			return out, nil
		}

		var rec struct {
			Seq      int64  `json:"seq"`
			PrevHash string `json:"prev_hash"`
			Hash     string `json:"hash"`
			TS       string `json:"ts"`
		}

		if err := json.Unmarshal(line, &rec); err != nil || rec.Seq < 1 || rec.Hash == "" {
			return nil, fmt.Errorf("line %d is not a record", len(out)+1)
		}

		ts, err := time.Parse(time.RFC3339Nano, rec.TS)
		if err != nil {
			return nil, fmt.Errorf("seq %d has no valid time", rec.Seq)
		}

		if rec.Seq > after {
			out = append(out, Stored{Seq: rec.Seq, PrevHash: rec.PrevHash, Hash: rec.Hash, TS: ts, Size: int64(len(line)), Line: bytes.Clone(bytes.TrimSuffix(line, []byte("\n")))})
		}
	}
}
