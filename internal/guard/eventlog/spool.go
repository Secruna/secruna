// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
)

// A record whose writer does not get the lock waits as a file in events/pending, without a place in
// the chain, until a holder of the lock appends it.
const (
	pendingDir    = "pending" // below events/
	pendingSuffix = ".json"
	begunSuffix   = ".begun"   // follows the name of a waiting record whose append has begun
	invalidSuffix = ".invalid" // follows the name of a file that holds no record
	pendingTmp    = "pending." // prefix of the temporary files in state/

	spoolAfter = 100 * time.Millisecond // the wait for the lock after which a record is saved, before the wait goes on
	maxDrain   = 8                      // waiting records that one append takes at each of its two tries
	maxPending = 2 * maxLine            // JSON text of a waiting record; its canonical form is limited by maxLine
)

// lockWait is what is left of the budget for the lock over several acquisitions.
type lockWait struct{ left time.Duration }

// acquire takes the lock of the log within what is left of w.
func (l *Log) acquire(ctx context.Context, w *lockWait) (*fslock.Lock, error) {
	opt := l.lockOptions()
	opt.Budget = max(w.left, 1) // zero would be the default

	now := opt.Now
	if now == nil {
		now = time.Now
	}

	start := now()
	lk, err := fslock.Acquire(ctx, l.path(eventsDir, lockFile), opt)
	w.left -= now().Sub(start)

	return lk, err
}

// lockMissed reports whether err means that the lock did not come free in time.
func lockMissed(err error) bool {
	return errors.Is(err, fslock.ErrTimeout) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func (l *Log) pendingPath(name string) string {
	return filepath.Join(l.cfg.Home, eventsDir, pendingDir, name)
}

// spool saves rec as a waiting record and returns its file name, which sorts by time. The file appears
// complete, by a rename from state/.
func (l *Log) spool(rec event.Record) (string, error) {
	if !event.ValidID(rec.ID) {
		return "", errors.New("the record has no event id")
	}

	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // the size stays close to the canonical form

	if err := enc.Encode(rec); err != nil {
		return "", err
	}

	tmp := l.path(stateDir, pendingTmp+rand.Text()+".tmp")

	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: a state file of the log.
	if err != nil {
		return "", err
	}

	_, err = f.Write(b.Bytes())
	if err == nil && l.cfg.Strict {
		err = l.sync(f)
	}

	err = errors.Join(err, f.Close())
	name := strings.ReplaceAll(rec.TS, ":", "") + "-" + rec.ID + pendingSuffix

	for try := 0; err == nil; try++ {
		if err = os.MkdirAll(l.pendingPath(""), 0o700); err != nil {
			break
		}

		// A holder that took the last waiting record may remove the directory in between.
		if err = os.Rename(tmp, l.pendingPath(name)); err == nil {
			return name, nil
		}

		if errors.Is(err, fs.ErrNotExist) && try < 10 {
			err = nil
		}
	}

	_ = os.Remove(tmp)

	return "", err
}

// parsePending decodes a waiting record. Whatever is not exactly one is an error.
func parsePending(raw []byte) (event.Record, error) {
	var rec event.Record

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields() // a member that is not known here would be lost

	if err := dec.Decode(&rec); err != nil {
		return event.Record{}, err
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return event.Record{}, errors.New("data after the record")
	}

	if !event.ValidID(rec.ID) {
		return event.Record{}, errors.New("the record has no event id")
	}

	return rec, nil
}

// waiting returns the names of the waiting records in their order. Without a readable directory there
// are none: that is no reason to refuse an append.
func (l *Log) waiting() []string {
	entries, err := os.ReadDir(l.pendingPath("")) // sorted by name
	if err != nil {
		return nil
	}

	var out []string

	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(strings.TrimSuffix(e.Name(), begunSuffix), pendingSuffix) {
			out = append(out, e.Name())
		}
	}

	return out
}

// drain appends up to maxDrain waiting records, each under a lock of its own so that no hold grows with
// their number. It returns an error only when the lock was missed, or for the record own (which may be
// ""), when it is written but not durable: every other record that fails keeps waiting.
func (l *Log) drain(ctx context.Context, own string, w *lockWait) error {
	names := l.waiting()
	if len(names) == 0 {
		return nil
	}

	var ownErr error

	for _, name := range names[:min(len(names), maxDrain)] {
		err := l.appendWaiting(ctx, name, w)
		if lockMissed(err) {
			return err
		}

		if own != "" && name == own && errors.Is(err, ErrNotDurable) {
			ownErr = err
		}
	}

	_ = os.Remove(l.pendingPath("")) // fails while anything is left in it

	return ownErr
}

// appendWaiting appends the waiting record name, which another holder may have taken since.
func (l *Log) appendWaiting(ctx context.Context, name string, w *lockWait) error {
	raw, err := readPending(l.pendingPath(name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}

	if err != nil {
		return notWritable("read a waiting record", err)
	}

	rec, err := parsePending(raw)
	if err == nil {
		_, err = l.prepare(rec)
	}

	if err != nil {
		return l.setAside(ctx, name, w)
	}

	return l.appendOne(ctx, rec, name, w, nil)
}

// readPending reads a waiting record, one byte more than allowed when it is too large.
func readPending(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a name read from events/pending.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, maxPending+1))
	if err == nil && len(raw) > maxPending {
		raw = nil // no record: parsePending refuses it
	}

	return raw, err
}

// setAside renames a file that holds no record, and records guard.error log.pending_invalid.
func (l *Log) setAside(ctx context.Context, name string, w *lockWait) error {
	err := os.Rename(l.pendingPath(name), l.pendingPath(name+invalidSuffix))
	if errors.Is(err, fs.ErrNotExist) {
		return nil // another process did
	}

	if err != nil {
		return notWritable("set a waiting file aside", err)
	}

	rec, err := event.NewError(l.envelope(), schema.EventError{Code: "log.pending_invalid"})
	if err != nil {
		return notWritable("record", err)
	}

	err = l.appendOne(ctx, rec, "", w, nil)
	if lockMissed(err) {
		_, serr := l.spool(rec)
		err = errors.Join(err, serr)
	}

	return err
}

// claim marks the waiting record name, under the lock, as one whose append has begun. It returns false
// when there is nothing to append: another holder took the record, or one was killed after it wrote the
// record and before it removed the file.
func (l *Log) claim(name string, rec event.Record) (bool, error) {
	path := l.pendingPath(name)

	if !strings.HasSuffix(name, begunSuffix) {
		err := os.Rename(path, path+begunSuffix)
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}

		if err != nil {
			return false, notWritable("mark a waiting record", err)
		}

		return true, nil
	}

	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}

	logged, err := l.logged(rec)
	if err != nil {
		return false, notWritable("look for a waiting record", err)
	}

	if logged {
		l.unclaim(name)
	}

	return !logged, nil
}

// unclaim removes the marked file of a record that is in the log. A file that stays is found there again.
func (l *Log) unclaim(name string) {
	_ = os.Remove(l.pendingPath(strings.TrimSuffix(name, begunSuffix) + begunSuffix))
}

// logged reports whether a complete line of the daily files from rec's day on is the record with its
// id. A record is never in an older file.
func (l *Log) logged(rec event.Record) (bool, error) {
	first, err := dayFile(rec.TS)
	if err != nil {
		return false, err
	}

	files, err := dayFiles(l.cfg.Home)
	if err != nil {
		return false, err
	}

	for _, file := range files {
		if file < first {
			continue
		}

		if found, err := holdsID(l.path(eventsDir, file), rec.ID); err != nil || found {
			return found, err
		}
	}

	return false, nil
}

func holdsID(path, id string) (bool, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a daily file of the log.
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()

	for r := bufio.NewReaderSize(f, tailWindow); ; {
		line, err := r.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			return false, nil // a torn last line is no record
		}

		if err != nil {
			return false, err
		}

		var stored struct {
			ID string `json:"id"`
		}

		if bytes.Contains(line, []byte(id)) && json.Unmarshal(line, &stored) == nil && stored.ID == id {
			return true, nil
		}
	}
}

// Flush appends the waiting records until none is left or none can be appended. Append takes only some
// of them, to keep its caller's wait short.
func (l *Log) Flush(ctx context.Context) error {
	for before := l.waiting(); len(before) > 0; {
		if err := l.drain(ctx, "", &lockWait{left: l.budget()}); err != nil {
			return notWritable("lock", err)
		}

		after := l.waiting()
		tried := before[:min(len(before), maxDrain)]

		if !slices.ContainsFunc(tried, func(name string) bool { return !slices.Contains(after, name) }) {
			return notWritable("flush", fmt.Errorf("%d records keep waiting", len(after)))
		}

		before = after
	}

	return nil
}
