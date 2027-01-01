// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/chain"
	"github.com/secruna/secruna/pkg/event"
)

// FailureKind is the failure kind (guard-runtime §9.2) of every error wrapping ErrNotWritable.
const FailureKind = "log_not_writable"

// ErrNotWritable wraps every error of Prune and Flush and every error of Append before the record's line
// is written (file not read or written; lock not acquired and the record not saved in events/pending
// either): the record is not in the log.
var ErrNotWritable = errors.New("eventlog: " + FailureKind)

// ErrNotDurable wraps an error of Append after the record's line is written (file size not read,
// head not replaced, strict fsync, close or unlock failed): the record is in the log, which the next
// append trusts over the head (§8.1), so appending the record again would duplicate it.
var ErrNotDurable = errors.New("eventlog: the record is written but not made durable")

// Retention bounds of log.retention_days (§8.7).
const (
	DefaultRetentionDays = 30
	MinRetentionDays     = 1
	MaxRetentionDays     = 365
)

// File names of §8.1.
const (
	eventsDir  = "events"
	stateDir   = "state"
	lockFile   = ".lock"
	headFile   = "chain-head.json"
	anchorFile = "chain-anchor.json"
	syncFile   = "sync.json" // written by the sync run, read by Verify only
	dayLayout  = "2006-01-02"
	fileSuffix = ".jsonl"
	headSize   = 512      // a stored head, padded with spaces; its members take about 280 bytes
	maxLine    = 16 << 10 // one stored record with its newline (§8.6 step 1)
	// maxState is the size limit of a state file; the writer of sync.json reads it with the same one.
	maxState = 64 << 10
)

// Config describes one event log.
type Config struct {
	// Home is $SECRUNA_HOME; the log lives in its events/ and state/ directories.
	Home string
	// ChainID, OS and Version fill the log's own records and the first record of a daily file.
	ChainID, OS, Version string
	// Strict is log.durability: strict: fsync the log file after every append.
	Strict bool
	// RetentionDays is log.retention_days; zero is DefaultRetentionDays.
	RetentionDays int
	// Now and NewID give time and id of the log's own records; Now also the day of retention.
	Now   func() time.Time
	NewID func() string
	// Lock tunes the lock; the zero value is the design's.
	Lock fslock.Options
	// LockBudget, when set, is asked at each append for the longest wait and replaces Lock.Budget: a
	// hook waits until shortly before its own deadline instead of dropping the record (NFR-3.5).
	LockBudget func() time.Duration
	// Kept, when set, is told the id of a record that Append saved in events/pending, while Append may still
	// wait for the lock: from then on the record is not lost, whatever happens to the caller.
	Kept func(id string)
	// TearPause, in a benchlock build only, splits each record write in two with a pause between,
	// so that a SIGKILL during the pause leaves a torn tail (§8.6, §20.3).
	TearPause time.Duration
}

// Log is the local event log of one $SECRUNA_HOME. Its methods are safe for concurrent use by
// several processes; within one process, appends are serialised by the same file lock.
type Log struct {
	cfg Config
	// sync is (*os.File).Sync; tests count calls.
	sync func(*os.File) error
	// stat is (*os.File).Stat of a daily file after its line is written; tests inject a failure.
	stat func(*os.File) (os.FileInfo, error)
	// sleep is time.Sleep; tests inject a recorder.
	sleep func(time.Duration)
	// open is os.OpenFile for the daily files, the head and its temporary file; tests probe the lock.
	open func(name string, flag int, perm os.FileMode) (*os.File, error)
	// readState is the function readState; tests count the reads of the head by its name.
	readState func(home, name string) ([]byte, error)
	// rename is os.Rename for the state files; tests inject a failure.
	rename func(oldpath, newpath string) error
	// prepare is the function prepare; tests probe the lock.
	prepare func(event.Record) (prepared, error)
	// recordHolds is set in a build with the tag benchlock: Append records the lock hold time,
	// from the lock acquired to the lock released, in holds (§8.5, §20.3).
	recordHolds bool
	holdsMu     sync.Mutex
	holds       []time.Duration
}

// benchlockBuild reports whether the binary was built with the tag benchlock. The tag is read
// from the build information, not from a //go:build constraint, because the structure check
// refuses a Go file that only another build compiles.
func benchlockBuild() bool {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}

	for _, s := range bi.Settings {
		if s.Key == "-tags" && slices.Contains(strings.Split(s.Value, ","), "benchlock") {
			return true
		}
	}

	return false
}

// head is state/chain-head.json.
type head struct {
	ChainID   string `json:"chain_id"`
	Seq       int64  `json:"seq"`
	Hash      string `json:"hash"`
	File      string `json:"file"`
	OffsetEnd int64  `json:"offset_end"`
	TS        string `json:"ts"`
}

// anchor is state/chain-anchor.json.
type anchor struct {
	ChainID           string `json:"chain_id"`
	Seq               int64  `json:"seq"`
	Hash              string `json:"hash"`
	PrunedThroughFile string `json:"pruned_through_file"`
}

// Open validates cfg and creates the directories of the log with mode 0700.
func Open(cfg Config) (*Log, error) {
	if cfg.RetentionDays == 0 {
		cfg.RetentionDays = DefaultRetentionDays
	}

	if cfg.RetentionDays < MinRetentionDays || cfg.RetentionDays > MaxRetentionDays {
		return nil, fmt.Errorf("eventlog: log.retention_days must be %d to %d", MinRetentionDays, MaxRetentionDays)
	}

	if cfg.Home == "" || cfg.ChainID == "" || cfg.Version == "" || cfg.Now == nil || cfg.NewID == nil {
		return nil, errors.New("eventlog: the config needs a home, a chain id, a version, a clock and an id source")
	}

	if !ValidChainID(cfg.ChainID) {
		return nil, errors.New("eventlog: the chain id is not a UUIDv7 (event-v1 chain_id)")
	}

	for _, dir := range []string{eventsDir, stateDir} {
		path := filepath.Join(cfg.Home, dir)
		if err := os.MkdirAll(path, 0o700); err != nil {
			return nil, fmt.Errorf("eventlog: create %s: %w", dir, err)
		}

		if err := os.Chmod(path, 0o700); err != nil { //nolint:gosec // G302: a directory needs x; SEC-30 sets 0700.
			return nil, fmt.Errorf("eventlog: mode of %s: %w", dir, err)
		}
	}

	return &Log{cfg: cfg, sync: (*os.File).Sync, stat: (*os.File).Stat, sleep: time.Sleep, open: os.OpenFile, readState: readState, rename: os.Rename, prepare: prepare, recordHolds: benchlockBuild()}, nil
}

func (l *Log) path(dir, name string) string { return filepath.Join(l.cfg.Home, dir, name) }

func notWritable(what string, err error) error {
	return fmt.Errorf("%w: %s: %w", ErrNotWritable, what, err)
}

func notDurable(what string, err error) error {
	return fmt.Errorf("%w: %s: %w", ErrNotDurable, what, err)
}

// Append seals rec (built by the caller outside the lock) and writes it as one line of the daily
// file of its UTC date (§8.5), after the records that wait in events/pending. A record that does not get
// the lock is saved there after spoolAfter, so that a caller that is killed while it waits loses
// nothing; when the lock does not come free within the budget it stays there for the next holder, and
// Append returns nil. Every error wraps ErrNotWritable, or ErrNotDurable once the line is written.
func (l *Log) Append(ctx context.Context, rec event.Record) error {
	return l.AppendThen(ctx, rec, nil)
}

// AppendThen is Append that calls then, when set, under the same lock hold once the record and its head
// are written, so that a file that belongs to the record is published without a second wait for the lock.
// then must be as short as a rename (NFR-3.5). It is not called when the append fails before that point,
// nor when the record is kept in events/pending for a later holder of the lock (Append returns nil then,
// and the file is not published); an error after it (unlock, strict fsync, close) wraps ErrNotDurable.
func (l *Log) AppendThen(ctx context.Context, rec event.Record, then func()) error {
	budget := l.budget()
	first := &lockWait{left: min(budget, spoolAfter)}

	err := ctx.Err() // a caller that is about to end has no time for the lock
	if err == nil {
		err = l.drain(ctx, "", first)
	}

	if err == nil {
		err = l.appendOne(ctx, rec, "", first, then)
	}

	if !lockMissed(err) {
		return err
	}

	if _, perr := l.prepare(rec); perr != nil {
		return perr // it could never be appended
	}

	rest := &lockWait{left: budget - spoolAfter}

	name, serr := l.spool(rec)
	if serr != nil {
		if err = l.appendOne(ctx, rec, "", rest, then); lockMissed(err) {
			err = errors.Join(err, notWritable("save the record for the next holder of the lock", serr))
		}

		return err
	}

	if l.cfg.Kept != nil {
		l.cfg.Kept(rec.ID)
	}

	if rest.left <= 0 || ctx.Err() != nil {
		return nil
	}

	if err := l.drain(ctx, name, rest); !lockMissed(err) {
		return err
	}

	return nil
}

// appendOne appends rec under one lock. waiting is the name of its file in events/pending, or "".
// then, when set, runs under that lock once the record and its head are written (AppendThen).
func (l *Log) appendOne(ctx context.Context, rec event.Record, waiting string, w *lockWait, then func()) error {
	p, err := l.prepare(rec)
	if err != nil {
		return err
	}

	s, err := l.stage(p.file)
	if err != nil {
		return err
	}
	defer s.discard()

	fl := l.preflush(p.file, &s)

	var first *prepared
	if s.log == nil && rec.ChainID == "" { // the record will probably open its daily file
		if fp, err := l.prepareFirst(rec); err == nil {
			first = &fp // on an error the locked path prepares it again, if it is needed
		}
	}

	lk, err := l.acquire(ctx, w)
	if err != nil {
		return notWritable("lock", err)
	}

	start := time.Now()

	if waiting != "" {
		if ok, err := l.claim(waiting, rec); !ok {
			if rerr := lk.Release(); rerr != nil && err == nil {
				err = notWritable("unlock", rerr)
			}

			return err
		}
	}

	f, err := l.appendLocked(p, first, fl, &s)

	if err == nil && then != nil {
		then()
	}

	inLog := err == nil || errors.Is(err, ErrNotDurable)
	if waiting != "" && inLog && !l.cfg.Strict {
		l.unclaim(waiting)
	}

	if rerr := lk.Release(); rerr != nil && err == nil {
		err = notDurable("unlock", rerr)
	}

	if l.recordHolds {
		l.holdsMu.Lock()
		l.holds = append(l.holds, time.Since(start))
		l.holdsMu.Unlock()
	}

	if f == nil {
		return err
	}

	if err == nil && l.cfg.Strict {
		if serr := l.sync(f); serr != nil {
			err = notDurable("fsync", serr)
		}
	}

	if waiting != "" && err == nil && l.cfg.Strict {
		l.unclaim(waiting) // until the fsync the waiting file is the durable copy
	}

	if cerr := f.Close(); cerr != nil && err == nil {
		err = notDurable("close", cerr)
	}

	return err
}

// budget returns the longest wait for the lock of one append.
func (l *Log) budget() time.Duration {
	budget := l.cfg.Lock.Budget
	if l.cfg.LockBudget != nil {
		budget = l.cfg.LockBudget()
	}

	if budget <= 0 {
		return fslock.DefaultBudget
	}

	return budget
}

// lockOptions returns the options of one append, with a yield before each attempt; acquire sets the budget.
func (l *Log) lockOptions() fslock.Options {
	opt := l.cfg.Lock

	sleep := opt.Sleep
	if sleep == nil {
		sleep = l.sleep
	}

	opt.Sleep = func(d time.Duration) {
		sleep(d)
		yieldCPU()
	}

	yieldCPU()

	return opt
}

// preflush syncs the previous daily file outside the lock when recFile starts a new day after the
// head that stage read. A failure leaves the locked path responsible for syncing; a concurrent append
// or recovery invalidates the saved head.
func (l *Log) preflush(recFile string, s *staged) head {
	h := s.seenAs
	if !s.seenOK { // no head that this version writes: another version's may still name the previous file
		b, err := l.readState(l.cfg.Home, headFile)
		if h = (head{}); err != nil || json.Unmarshal(b, &h) != nil || !isDayFile(h.File) {
			return head{}
		}
	}
	if recFile <= h.File {
		return head{}
	}
	info, err := os.Stat(l.path(eventsDir, h.File)) // size before fsync
	if err != nil || info.Size() != h.OffsetEnd || l.syncFile(h.File) != nil {
		return head{}
	}
	return h
}

// prepareFirst prepares rec as the first record of a daily file, which carries the chain id and the OS.
func (l *Log) prepareFirst(rec event.Record) (prepared, error) {
	rec.ChainID, rec.OS = l.cfg.ChainID, l.cfg.OS

	return l.prepare(rec)
}

// appendLocked finds the head under the lock, writes recovery records, then rec; it returns rec's file.
// first is rec prepared as the first record of a daily file, or nil.
func (l *Log) appendLocked(rec prepared, first *prepared, fl head, s *staged) (*os.File, error) {
	h, pending, err := l.currentHead(rec.file, s)
	if err != nil {
		return nil, err
	}

	for _, p := range pending {
		var f *os.File

		prepared, perr := l.prepare(p)
		if perr != nil {
			return nil, perr
		}
		if h, f, err = l.write(h, prepared, nil, fl, s, notWritable); err != nil {
			return nil, err
		}

		if err := f.Close(); err != nil {
			return nil, notWritable("close", err)
		}

		if s.head == nil {
			l.openHead(s) // the recovery record created it
		}
	}

	// Once the caller's record is in the log, recovery trusts it over the head (§8.1).
	_, f, err := l.write(h, rec, first, fl, s, notDurable)

	return f, err
}

// dayFile returns the daily file name of a record time "YYYY-MM-DDT…Z".
func dayFile(ts string) (string, error) {
	if len(ts) < len(dayLayout) {
		return "", errors.New("the record has no time")
	}

	if _, err := time.Parse(dayLayout, ts[:len(dayLayout)]); err != nil {
		return "", errors.New("the record time has no date")
	}

	return ts[:len(dayLayout)] + fileSuffix, nil
}

// isDayFile reports whether name is the name of a daily file, without any other path element.
func isDayFile(name string) bool {
	f, err := dayFile(name)

	return err == nil && f == name
}

// currentHead returns the head when its file has the recorded size and no later daily file exists;
// otherwise it recovers the head (§8.6) and returns the records that recovery appends first. A stored
// head that is too large, does not parse or names no daily file is not one: the log is the source of
// truth (§8.1), and a path from the head would lead the append out of events/.
func (l *Log) currentHead(recFile string, s *staged) (head, []event.Record, error) {
	if h, ok := s.readHead(); ok && recFile <= h.File && l.atEnd(h, s) {
		return h, nil, nil
	}

	// The head opened before the lock may have been replaced since: use the one that has the name now.
	l.openHead(s)

	b, err := l.readState(l.cfg.Home, headFile)
	tooLarge := errors.Is(err, errStateTooLarge)

	if err != nil && !tooLarge && !errors.Is(err, fs.ErrNotExist) {
		return head{}, nil, notWritable("read the head", err)
	}

	if tooLarge || len(b) > headSize {
		s.closeHead() // overwriting would leave its end behind: replace it
	}

	var stored *head

	var h head
	if err == nil && json.Unmarshal(b, &h) == nil && isDayFile(h.File) {
		later := false
		if recFile > h.File { // a day change: a crash may have left a newer file behind the head
			files, err := dayFiles(l.cfg.Home)
			later = err != nil || (len(files) > 0 && files[len(files)-1] > h.File)
		}

		if !later && l.atEnd(h, s) {
			return h, nil, nil
		}

		stored = &h
	}

	return l.recoverHead(stored)
}

// atEnd reports whether h names the end of its daily file.
func (l *Log) atEnd(h head, s *staged) bool {
	var info os.FileInfo

	var err error
	if s.log != nil && s.name == h.File {
		info, err = s.log.Stat() // daily files are appended to and truncated, never replaced
	} else {
		info, err = os.Stat(l.path(eventsDir, h.File))
	}

	return err == nil && info.Size() == h.OffsetEnd
}

// write seals rec after h, appends it to its daily file with one write and replaces the head,
// using the files of s when they fit. At a day change it fsyncs unless fl covers the same head,
// including its chain hash, and seals first, when set, in place of p, as the first record of the new
// file. headFailed is the error of a record whose head is not written.
func (l *Log) write(h head, p prepared, first *prepared, fl head, s *staged, headFailed func(string, error) error) (head, *os.File, error) {
	file := p.file

	if h.File != "" && file <= h.File {
		file = h.File // a clock that went back stays in the newest file
	}

	if file != h.File {
		if h.File != "" && fl != h {
			if err := l.syncFile(h.File); err != nil {
				return h, nil, err
			}
		}

		if first != nil {
			p = *first
		} else if p.rec.ChainID == "" {
			var err error
			if p, err = l.prepareFirst(p.rec); err != nil {
				return h, nil, err
			}
		}
	}

	line, link, err := p.seal(chain.Link{Seq: h.Seq, Hash: h.Hash})
	if err != nil {
		return h, nil, err
	}

	f := s.takeLog(file)
	if f == nil {
		if f, err = l.open(l.path(eventsDir, file), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600); err != nil {
			return h, nil, notWritable("open", err)
		}
	}

	if err = l.writeLine(f, append(line, '\n')); err != nil {
		_ = f.Close()

		return h, nil, notWritable("write", err)
	}

	info, err := l.stat(f)
	if err != nil {
		_ = f.Close()

		return h, nil, headFailed("stat "+file, err)
	}

	next := head{ChainID: l.cfg.ChainID, Seq: link.Seq, Hash: link.Hash, File: file, OffsetEnd: info.Size(), TS: p.rec.TS}
	if err := l.replaceHead(s, next); err != nil {
		_ = f.Close()

		return h, nil, headFailed("replace "+headFile, err)
	}

	return next, f, nil
}

// writeLine appends one complete record line. In a benchlock build with TearPause set, it writes
// the line in two halves with the pause between so that a SIGKILL can tear the tail (§8.6, §20.3).
func (l *Log) writeLine(f *os.File, full []byte) error {
	if l.recordHolds && l.cfg.TearPause > 0 && len(full) > 1 {
		mid := len(full) / 2
		if _, err := f.Write(full[:mid]); err != nil {
			return err
		}

		l.sleep(l.cfg.TearPause)

		_, err := f.Write(full[mid:])

		return err
	}

	_, err := f.Write(full)

	return err
}

// syncFile fsyncs a daily file: the only fsync under the lock, at a day change when preflush did not cover it.
func (l *Log) syncFile(name string) error {
	f, err := os.OpenFile(l.path(eventsDir, name), os.O_RDWR, 0)
	if err == nil {
		err = errors.Join(l.sync(f), f.Close())
	}

	if err != nil {
		return notWritable("fsync the previous file", err)
	}

	return nil
}

// replace writes v as JSON to state/<name>.tmp and renames it over state/<name>.
func (l *Log) replace(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encode %s: %w", name, err)
	}

	return l.replaceBytes(name, b)
}

func (l *Log) replaceBytes(name string, b []byte) error {
	tmp := l.path(stateDir, name+".tmp")

	f, err := l.open(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err == nil {
		_, err = f.Write(b)
		err = errors.Join(err, f.Close())
	}

	if err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}

	return l.rename(tmp, l.path(stateDir, name))
}

// dayFiles returns the daily files of home in date order.
func dayFiles(home string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(home, eventsDir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, fmt.Errorf("eventlog: list the daily files: %w", err)
	}

	var out []string

	for _, e := range entries { // ReadDir sorts by name: date order
		if name := e.Name(); e.Type().IsRegular() && isDayFile(name) {
			out = append(out, name)
		}
	}

	return out, nil
}

// errStateTooLarge is the error of a state file larger than maxState.
var errStateTooLarge = errors.New("the state file is too large")

// readState reads state/<name> of home, at most maxState bytes.
func readState(home, name string) ([]byte, error) {
	f, err := os.Open(filepath.Join(home, stateDir, name)) //nolint:gosec // G304: a state file of the log.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	b, err := io.ReadAll(io.LimitReader(f, maxState+1))
	if err != nil {
		return nil, err
	}

	if len(b) > maxState {
		return nil, errStateTooLarge
	}

	return b, nil
}

// readAnchor returns the link of state/chain-anchor.json of home and the newest daily file it covers,
// or genesis and "" when it is absent. Every record up to that file is pruned: a crash between the
// anchor and the deletion (§8.7 step 3) can leave such files behind, which are not part of the chain.
func readAnchor(home string) (chain.Link, string, error) {
	b, err := readState(home, anchorFile)
	if errors.Is(err, fs.ErrNotExist) {
		return chain.GenesisLink(), "", nil
	}

	var a anchor
	if err == nil {
		err = json.Unmarshal(b, &a)
	}

	if err != nil {
		return chain.Link{}, "", fmt.Errorf("eventlog: read the anchor: %w", err)
	}

	if !isDayFile(a.PrunedThroughFile) {
		a.PrunedThroughFile = "" // covers no file: every one is verified
	}

	return chain.Link{Seq: a.Seq, Hash: a.Hash}, a.PrunedThroughFile, nil
}
