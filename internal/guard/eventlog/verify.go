// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/secruna/secruna/pkg/chain"
)

// Reasons of a Report failure that are not one of chain's.
const (
	// ReasonTailTruncated: chain-head.json names a later seq than the last record of the log.
	ReasonTailTruncated chain.Reason = "tail_truncated"
	// ReasonTornTail: the last line of a daily file has no newline.
	ReasonTornTail chain.Reason = "torn_tail"
	// ReasonNoRecords: the log holds no record to verify.
	ReasonNoRecords chain.Reason = "no_records"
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

// Verify checks the log of home without the lock (§8.8): from the anchor or genesis through every
// daily file, then against the head. A broken chain is a Failure; an error means unreadable.
func Verify(ctx context.Context, home string) (Report, error) {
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

	next := from.Seq + 1

	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return Report{}, fmt.Errorf("eventlog: verify: %w", err)
		}

		b, err := os.ReadFile(filepath.Join(home, eventsDir, file)) //nolint:gosec // G304: a daily file of the log.
		if err != nil {
			return Report{}, fmt.Errorf("eventlog: read %s: %w", file, err)
		}

		n := 0
		for line := range bytes.Lines(b) {
			n++

			content, complete := bytes.CutSuffix(line, []byte("\n"))
			if !complete {
				return Report{Failure: &chain.Failure{Seq: next, Reason: ReasonTornTail}, File: file, Line: n}, nil
			}

			rec, err := v.Verify(content)

			var fail *chain.Failure
			if errors.As(err, &fail) {
				return Report{Failure: fail, File: file, Line: n}, nil
			}

			if err != nil {
				return Report{}, fmt.Errorf("eventlog: verify: %w", err)
			}

			next = rec.Seq + 1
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

	return rep, compareHead(home, &rep)
}

// compareHead fails rep when the head names a later record than the log, or another last hash.
func compareHead(home string, rep *Report) error {
	b, err := os.ReadFile(filepath.Join(home, stateDir, headFile)) //nolint:gosec // G304: the head of the log.
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}

	var h head
	if err == nil {
		err = json.Unmarshal(b, &h)
	}

	if err != nil {
		return fmt.Errorf("eventlog: read the head: %w", err)
	}

	switch {
	case h.Seq > rep.Head.Seq:
		rep.Failure = &chain.Failure{Seq: rep.Head.Seq + 1, Reason: ReasonTailTruncated}
	case h.Seq == rep.Head.Seq && h.Hash != rep.Head.Hash:
		rep.Failure = &chain.Failure{Seq: h.Seq, Reason: chain.ReasonHashMismatch}
	}

	return nil
}
