// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/secruna/secruna/pkg/chain"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
)

// tailWindow is how much of the end of a daily file recovery reads (§8.6 step 1).
const tailWindow = 64 << 10

// recoverHead rebuilds the head under the lock (§8.6): truncate a torn last line, adopt the last
// complete line, and return guard.error log.torn_tail and/or guard.tamper.detected records to
// append first. With no record in any file, the head is the anchor or genesis. A stored head
// with a later seq than the log (records removed from the tail) is kept, after a
// guard.tamper.detected log_truncated record, so that the gap stays visible (§8.8 step 3).
func (l *Log) recoverHead(stored *head) (head, []event.Record, error) {
	h, pending, discarded, err := l.logHead()
	if err != nil {
		return head{}, nil, err
	}

	// A torn last line may be the head's own record, whose seq §8.6 step 5 reuses.
	if torn := int64(min(discarded, 1)); stored != nil && stored.Seq > h.Seq+torn {
		path := l.path(eventsDir, stored.File)

		rec, err := l.tamper(path, "log_truncated")
		if err != nil {
			return head{}, nil, err
		}

		h.Seq, h.Hash, pending = stored.Seq, stored.Hash, append(pending, rec)
	}

	return h, pending, nil
}

// logHead returns the head that the newest record of the log names, the recovery records, and
// the bytes discarded from a torn last line.
func (l *Log) logHead() (head, []event.Record, int64, error) {
	files, err := dayFiles(l.cfg.Home)
	if err != nil {
		return head{}, nil, 0, notWritable("recover", err)
	}

	var pending []event.Record

	var torn int64

	for i := len(files) - 1; i >= 0; i-- {
		line, size, discarded, err := lastLine(l.path(eventsDir, files[i]), i == len(files)-1)
		if err != nil {
			return head{}, nil, 0, notWritable("recover "+files[i], err)
		}

		if discarded > 0 {
			torn = discarded

			rec, err := event.NewError(l.envelope(), schema.EventError{Code: "log.torn_tail", BytesDiscarded: &discarded})
			if err != nil {
				return head{}, nil, 0, notWritable("recover", err)
			}

			pending = append(pending, rec)
		}

		if line == nil {
			continue
		}

		h, intact, err := adopt(line)
		if err != nil {
			return head{}, nil, 0, notWritable("recover "+files[i], err)
		}

		h.ChainID, h.File, h.OffsetEnd = l.cfg.ChainID, files[i], size

		if !intact {
			rec, err := l.tamper(l.path(eventsDir, files[i]), "modified")
			if err != nil {
				return head{}, nil, 0, err
			}

			pending = append(pending, rec)
		}

		return h, pending, torn, nil
	}

	start, _, err := readAnchor(l.cfg.Home)
	if err != nil {
		return head{}, nil, 0, notWritable("recover", err)
	}

	return head{ChainID: l.cfg.ChainID, Seq: start.Seq, Hash: start.Hash}, pending, torn, nil
}

// tamper returns a guard.tamper.detected record with one finding of state on the log file path.
func (l *Log) tamper(path, state string) (event.Record, error) {
	rec, err := event.NewTamperDetected(l.envelope(), schema.Tamper{Findings: []schema.TamperFinding{{
		Client: "secruna", Path: displayPath(path), State: state,
	}}})
	if err != nil {
		return event.Record{}, notWritable("recover", err)
	}

	return rec, nil
}

func (l *Log) envelope() event.Envelope {
	return event.Envelope{ID: l.cfg.NewID(), TS: l.cfg.Now(), Version: l.cfg.Version}
}

// lastLine returns the last complete line (nil if none), the size after truncation and the bytes
// discarded from a torn last line; a torn line is an error unless truncate is set, and so is a last
// line longer than tailWindow: neither is what a crash of an append leaves, so it is not repaired.
func lastLine(path string, truncate bool) ([]byte, int64, int64, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0) //nolint:gosec // G304: a daily file of the log.
	if err != nil {
		return nil, 0, 0, fmt.Errorf("open: %w", err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, 0, 0, fmt.Errorf("stat: %w", err)
	}

	size := info.Size()
	buf := make([]byte, min(size, tailWindow))

	if _, err := f.ReadAt(buf, size-int64(len(buf))); err != nil && !errors.Is(err, io.EOF) {
		return nil, 0, 0, fmt.Errorf("read: %w", err)
	}

	var discarded int64

	if len(buf) > 0 && buf[len(buf)-1] != '\n' {
		end := bytes.LastIndexByte(buf, '\n') + 1
		if !truncate || (end == 0 && size > int64(len(buf))) {
			return nil, 0, 0, errors.New("the last line is torn")
		}

		keep := size - int64(len(buf)) + int64(end)
		if err := f.Truncate(keep); err != nil {
			return nil, 0, 0, fmt.Errorf("truncate: %w", err)
		}

		discarded, size, buf = size-keep, keep, buf[:end]
	}

	if len(buf) == 0 {
		return nil, size, discarded, nil
	}

	start := bytes.LastIndexByte(buf[:len(buf)-1], '\n') + 1
	if start == 0 && size > int64(len(buf)) {
		return nil, 0, 0, errors.New("the last line is longer than the window")
	}

	return buf[start : len(buf)-1], size, discarded, nil
}

// adopt returns the head that a stored line names, and whether its hash verifies. A line that
// does not parse, or names no seq and hash, is an error: recovery does not guess.
func adopt(line []byte) (head, bool, error) {
	var rec struct {
		Seq      int64  `json:"seq"`
		Hash     string `json:"hash"`
		PrevHash string `json:"prev_hash"`
		TS       string `json:"ts"`
	}

	if err := json.Unmarshal(line, &rec); err != nil || rec.Seq < 1 || rec.Hash == "" {
		return head{}, false, errors.New("the last line is not a record")
	}

	v, err := chain.NewVerifier(chain.EventLog(), chain.Link{Seq: rec.Seq - 1, Hash: rec.PrevHash})
	intact := err == nil
	if intact {
		_, err = v.Verify(line)
		intact = err == nil
	}

	return head{Seq: rec.Seq, Hash: rec.Hash, TS: rec.TS}, intact, nil
}

// displayPath renders path in the path form of §8.4: "~/"-prefixed below the user's home.
func displayPath(path string) string {
	if home, err := os.UserHomeDir(); err == nil {
		if rel, ok := strings.CutPrefix(path, home+string(filepath.Separator)); ok {
			return "~/" + filepath.ToSlash(rel)
		}
	}

	return filepath.ToSlash(path)
}
