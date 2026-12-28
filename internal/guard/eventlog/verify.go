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
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/secruna/secruna/pkg/chain"
)

// Reasons of a Report failure that are not one of chain's.
const (
	// ReasonTailTruncated: chain-head.json, or Control's acknowledgement in sync.json, names a later
	// seq than the last record of the log.
	ReasonTailTruncated chain.Reason = "tail_truncated"
	// ReasonTornTail: the last line of a daily file has no newline.
	ReasonTornTail chain.Reason = "torn_tail"
	// ReasonNoRecords: the log holds no record to verify.
	ReasonNoRecords chain.Reason = "no_records"
	// ReasonLineTooLong: a line is longer than a record may be (16 KiB with its newline).
	ReasonLineTooLong chain.Reason = "line_too_long"
	// ReasonHeadMissing: the log holds records but no chain-head.json, so a removed tail would not show.
	ReasonHeadMissing chain.Reason = "head_missing"
)

// Report is the result of Verify.
type Report struct {
	// Records is the number of verified records; Head the last verified position.
	Records int
	Head    chain.Link
	// Failure is the first failing position, nil when the chain is intact.
	Failure *chain.Failure
	// File and Line (from 1) locate the failing line; empty for a failure not on a line.
	File string
	Line int
	// ControlSeq is the seq that Control acknowledged when the log ends before it; 0 otherwise.
	ControlSeq int64
}

// Intact reports whether the chain verified: at least one record and no failure.
func (r Report) Intact() bool { return r.Failure == nil && r.Records > 0 }

// String is the line that `secruna guard log --verify` prints (§8.8 step 5).
func (r Report) String() string {
	if r.Intact() {
		return fmt.Sprintf("chain intact · %d records · head %s", r.Records, shortHash(r.Head.Hash))
	}

	if r.Failure == nil {
		return "chain not verified"
	}

	s := fmt.Sprintf("chain broken at seq %d: %s", r.Failure.Seq, r.Failure.Reason)
	if r.File != "" {
		s += fmt.Sprintf(" (%s line %d)", r.File, r.Line)
	}

	if r.ControlSeq > 0 {
		s += fmt.Sprintf(" (Control holds seq %d)", r.ControlSeq)
	}

	return s
}

// ExitCode is the exit code of `guard log --verify`: 0 when intact, 1 otherwise.
func (r Report) ExitCode() int {
	if r.Intact() {
		return 0
	}

	return 1
}

func shortHash(h string) string {
	h = strings.TrimPrefix(h, "sha256:")

	return h[:min(len(h), 12)]
}

// Verify checks the log of home without the lock (§8.8): it reads the head and Control's
// acknowledgement first, so that a concurrent append only lengthens the log, then verifies from the
// anchor or genesis through every daily file and compares both. A broken chain is a Failure; an
// error means unreadable and comes with a report that is not intact.
func Verify(ctx context.Context, home string) (Report, error) {
	h, hasHead, err := loadHead(home)
	if err != nil {
		return Report{}, err
	}

	ack, err := loadAcknowledged(home)
	if err != nil {
		return Report{}, err
	}

	from, err := readAnchor(home)
	if err != nil {
		return Report{}, err
	}

	v, err := chain.NewVerifier(chain.EventLog(), from)
	if err != nil {
		return Report{}, fmt.Errorf("eventlog: anchor: %w", err)
	}

	files, err := dayFiles(home)
	if err != nil {
		return Report{}, err
	}

	// headHash and ackHash are the hashes of the records at the head's and the acknowledged seq,
	// once verified.
	headHash, ackHash := "", ""
	note := func(seq int64, hash string) {
		if seq == h.Seq {
			headHash = hash
		}

		if seq == ack.Seq {
			ackHash = hash
		}
	}

	note(from.Seq, from.Hash)

	next := from.Seq + 1

	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return Report{}, fmt.Errorf("eventlog: verify: %w", err)
		}

		fail, err := verifyFile(filepath.Join(home, eventsDir, file), v, &next, func(rec chain.Verified) { note(rec.Seq, rec.Hash) })
		if err != nil {
			return Report{}, fmt.Errorf("eventlog: verify %s: %w", file, err)
		}

		if fail != nil {
			fail.File = file

			return *fail, nil
		}
	}

	res, err := v.Finish()
	if errors.Is(err, chain.ErrNoRecords) {
		return Report{Failure: &chain.Failure{Seq: next, Reason: ReasonNoRecords}}, nil
	}

	if err != nil {
		return Report{}, fmt.Errorf("eventlog: verify: %w", err)
	}

	rep := Report{Records: res.Records, Head: res.Head}

	switch {
	case ack.Seq > res.Head.Seq:
		rep.Failure, rep.ControlSeq = &chain.Failure{Seq: res.Head.Seq + 1, Reason: ReasonTailTruncated}, ack.Seq
	case !hasHead:
		rep.Failure = &chain.Failure{Seq: res.Head.Seq + 1, Reason: ReasonHeadMissing}
	case h.Seq > res.Head.Seq:
		rep.Failure = &chain.Failure{Seq: res.Head.Seq + 1, Reason: ReasonTailTruncated}
	case headHash != "" && h.Hash != headHash:
		rep.Failure = &chain.Failure{Seq: h.Seq, Reason: chain.ReasonHashMismatch}
	case ack.Seq > 0 && ack.Hash != "" && ackHash != "" && ack.Hash != ackHash:
		rep.Failure = &chain.Failure{Seq: ack.Seq, Reason: chain.ReasonHashMismatch}
	}

	return rep, nil
}

// verifyFile feeds every line of the daily file at path to v, at most maxLine bytes each, and
// calls each for every verified record; next is the seq expected next. A failing line is a Report
// without its File; an error means unreadable.
func verifyFile(path string, v *chain.Verifier, next *int64, each func(chain.Verified)) (*Report, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a daily file of the log.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	r := bufio.NewReaderSize(f, maxLine)

	for n := 1; ; n++ {
		line, err := r.ReadSlice('\n')

		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			return &Report{Failure: &chain.Failure{Seq: *next, Reason: ReasonLineTooLong}, Line: n}, nil
		case errors.Is(err, io.EOF) && len(line) == 0:
			return nil, nil
		case errors.Is(err, io.EOF):
			return &Report{Failure: &chain.Failure{Seq: *next, Reason: ReasonTornTail}, Line: n}, nil
		case err != nil:
			return nil, err
		}

		rec, err := v.Verify(line[:len(line)-1])

		var fail *chain.Failure
		if errors.As(err, &fail) {
			return &Report{Failure: fail, Line: n}, nil
		}

		if err != nil {
			return nil, err
		}

		*next = rec.Seq + 1
		each(rec)
	}
}

// readStable reads a file that an append may be overwriting, until two reads agree: one read alone can
// hold the seq of one head and the hash of the next.
func readStable(path string) ([]byte, error) {
	const reads = 10

	var last []byte

	for i := range reads {
		b, err := os.ReadFile(path) //nolint:gosec // G304: the head of the log.
		if err != nil {
			return nil, err
		}

		if i > 0 && bytes.Equal(b, last) {
			return b, nil
		}

		last = b
	}

	return nil, errors.New("the file keeps changing")
}

// loadHead returns state/chain-head.json of home and whether it exists.
func loadHead(home string) (head, bool, error) {
	b, err := readStable(filepath.Join(home, stateDir, headFile))
	if errors.Is(err, fs.ErrNotExist) {
		return head{}, false, nil
	}

	var h head
	if err == nil {
		err = json.Unmarshal(b, &h)
	}

	if err != nil {
		return head{}, false, fmt.Errorf("eventlog: read the head: %w", err)
	}

	return h, true, nil
}

// loadAcknowledged returns the last seq and hash that Control acknowledged, from state/sync.json of
// home; the zero link when nothing was uploaded.
func loadAcknowledged(home string) (chain.Link, error) {
	f, err := os.Open(filepath.Join(home, stateDir, syncFile)) //nolint:gosec // G304: the sync state beside the log.
	if errors.Is(err, fs.ErrNotExist) {
		return chain.Link{}, nil
	}

	if err != nil {
		return chain.Link{}, fmt.Errorf("eventlog: read the sync state: %w", err)
	}
	defer func() { _ = f.Close() }()

	var ack struct {
		Seq  int64  `json:"acknowledged_through_seq"`
		Hash string `json:"acknowledged_through_hash"`
	}

	b, err := io.ReadAll(io.LimitReader(f, maxSyncState+1))
	if err == nil && len(b) > maxSyncState {
		err = fmt.Errorf("it exceeds %d bytes", maxSyncState)
	}

	if err == nil {
		err = json.Unmarshal(b, &ack)
	}

	if err == nil && ack.Seq < 0 {
		err = errors.New("the acknowledged seq is negative")
	}

	if err != nil {
		return chain.Link{}, fmt.Errorf("eventlog: read the sync state: %w", err)
	}

	return chain.Link{Seq: ack.Seq, Hash: ack.Hash}, nil
}
