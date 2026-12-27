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
	// Line is the stored line without the newline; nil in an entry of Index.
	Line []byte

	file   string
	offset int64
}

// Read returns in order the records with seq > after from the daily files dated on or after
// the UTC date of since (the zero time reads every file). It takes no lock: the log is the upload
// queue (guard-runtime §14.4.1 step 1). A torn last line, with no newline, is not returned; a
// complete line that is not a record, or a line over the record bound, is an error (fail closed).
func Read(ctx context.Context, home string, after int64, since time.Time) ([]Stored, error) {
	return collect(ctx, home, after, since, func(r Stored) Stored {
		r.Line = bytes.Clone(r.Line)
		return r
	})
}

// Index is Read without the lines, so that a long queue does not stay in memory; Lines reads them.
func Index(ctx context.Context, home string, after int64, since time.Time) ([]Stored, error) {
	return collect(ctx, home, after, since, func(r Stored) Stored {
		r.Line = nil
		return r
	})
}

func collect(ctx context.Context, home string, after int64, since time.Time, keep func(Stored) Stored) ([]Stored, error) {
	var out []Stored

	err := Each(ctx, home, after, since, func(r Stored) { out = append(out, keep(r)) })
	if err != nil {
		return nil, err
	}

	return out, nil
}

// Each calls visit with every record Read returns, in order. Line is valid only during the call.
func Each(ctx context.Context, home string, after int64, since time.Time, visit func(Stored)) error {
	files, err := dayFiles(home)
	if err != nil {
		return err
	}

	from := since.UTC().Format(dayLayout) + fileSuffix

	for _, name := range files {
		if !since.IsZero() && name < from {
			continue
		}

		if err := ctx.Err(); err != nil {
			return err
		}

		if err := readFile(home, name, after, visit); err != nil {
			return fmt.Errorf("eventlog: read %s: %w", name, err)
		}
	}

	return nil
}

// Lines reads the lines of Index entries. It keeps the last daily file open; Close releases it.
type Lines struct {
	home, name string
	f          *os.File
}

// NewLines returns a reader of the lines of the log of home.
func NewLines(home string) *Lines { return &Lines{home: home} }

// Close closes the open daily file, if any.
func (l *Lines) Close() {
	if l.f != nil {
		_ = l.f.Close()
	}

	l.name, l.f = "", nil
}

// Read returns the stored line of r without the newline. A file that is gone, or that no longer holds
// r at its place, is an error (fail closed).
func (l *Lines) Read(r Stored) ([]byte, error) {
	if l.f == nil || l.name != r.file {
		l.Close()

		f, err := os.Open(filepath.Join(l.home, eventsDir, r.file))
		if err != nil {
			return nil, fmt.Errorf("eventlog: read seq %d: %w", r.Seq, err)
		}

		l.name, l.f = r.file, f
	}

	line := make([]byte, r.Size)
	if _, err := l.f.ReadAt(line, r.offset); err != nil {
		return nil, fmt.Errorf("eventlog: read seq %d: %w", r.Seq, err)
	}

	var rec struct {
		Seq  int64  `json:"seq"`
		Hash string `json:"hash"`
	}

	body, whole := bytes.CutSuffix(line, []byte("\n"))
	if !whole || json.Unmarshal(body, &rec) != nil || rec.Seq != r.Seq || rec.Hash != r.Hash {
		return nil, fmt.Errorf("eventlog: seq %d is no longer at its place in %s", r.Seq, r.file)
	}

	return body, nil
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

func readFile(home, name string, after int64, visit func(Stored)) error {
	f, err := os.Open(filepath.Join(home, eventsDir, name)) //nolint:gosec // G304: a daily file of the log, named by dayFiles.
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	r := bufio.NewReaderSize(f, maxLine)

	for n, offset := 1, int64(0); ; n++ {
		line, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return fmt.Errorf("a line exceeds %d bytes", maxLine)
		}

		if err != nil { // io.EOF: a torn tail, if any, is left to recovery (§8.6)
			return nil
		}

		var rec struct {
			Seq      int64  `json:"seq"`
			PrevHash string `json:"prev_hash"`
			Hash     string `json:"hash"`
			TS       string `json:"ts"`
		}

		if err := json.Unmarshal(line, &rec); err != nil || rec.Seq < 1 || rec.Hash == "" {
			return fmt.Errorf("line %d is not a record", n)
		}

		ts, err := time.Parse(time.RFC3339Nano, rec.TS)
		if err != nil {
			return fmt.Errorf("seq %d has no valid time", rec.Seq)
		}

		if rec.Seq > after {
			visit(Stored{Seq: rec.Seq, PrevHash: rec.PrevHash, Hash: rec.Hash, TS: ts, Size: int64(len(line)), Line: bytes.TrimSuffix(line, []byte("\n")), file: name, offset: offset})
		}

		offset += int64(len(line))
	}
}
