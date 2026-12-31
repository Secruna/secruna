// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"context"
	"errors"
	"os"

	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/chain"
)

// Prune deletes under the lock the daily files older than log.retention_days except the newest,
// after verifying them and writing state/chain-anchor.json from the last record deleted (§8.7; the
// upload-pending rule is not implemented). A file that does not verify is kept and is an error. A file
// that the anchor already covers, left by an interrupted run, is only deleted. It returns the deleted
// names in date order; errors wrap ErrNotWritable. It appends the waiting records first (Flush).
func (l *Log) Prune(ctx context.Context) ([]string, error) {
	ferr := l.Flush(ctx)
	if lockMissed(ferr) {
		return nil, ferr
	}

	lk, err := fslock.Acquire(ctx, l.path(eventsDir, lockFile), l.cfg.Lock)
	if err != nil {
		return nil, notWritable("lock", err)
	}

	deleted, err := l.pruneLocked(ctx)
	l.pruneTmp()

	if rerr := lk.Release(); rerr != nil && err == nil {
		err = notWritable("unlock", rerr)
	}

	return deleted, errors.Join(err, ferr)
}

func (l *Log) pruneLocked(ctx context.Context) ([]string, error) {
	files, err := dayFiles(l.cfg.Home)
	if err != nil {
		return nil, notWritable("prune", err)
	}

	cutoff := l.cfg.Now().UTC().AddDate(0, 0, -l.cfg.RetentionDays).Format(dayLayout) + fileSuffix

	var old []string

	for _, f := range files[:max(len(files)-1, 0)] {
		if f < cutoff {
			old = append(old, f)
		}
	}

	if len(old) == 0 {
		return nil, nil
	}

	// The files to delete must verify from the current anchor, so that deleting them never hides a
	// modified record; the anchor is the last record of the newest one (an empty file adds none).
	from, through, err := readAnchor(l.cfg.Home)
	if err != nil {
		return nil, notWritable("prune", err)
	}

	v, err := chain.NewVerifier(chain.EventLog(), from)
	if err != nil {
		return nil, notWritable("prune", err)
	}

	next := from.Seq + 1
	for _, f := range old {
		if f <= through {
			continue
		}

		fail, err := verifyFile(ctx, l.path(eventsDir, f), v, &next, func(chain.Verified) {})
		if err == nil && fail != nil {
			err = fail.Failure
		}

		if err != nil {
			return nil, notWritable("prune "+f, err)
		}
	}

	if res, err := v.Finish(); err == nil {
		a := anchor{ChainID: l.cfg.ChainID, Seq: res.Head.Seq, Hash: res.Head.Hash, PrunedThroughFile: old[len(old)-1]}
		if err := l.replace(anchorFile, a); err != nil {
			return nil, notWritable("prune", err)
		}
	} else if !errors.Is(err, chain.ErrNoRecords) {
		return nil, notWritable("prune", err)
	}

	for i, f := range old {
		if err := os.Remove(l.path(eventsDir, f)); err != nil {
			return old[:i], notWritable("delete "+f, err)
		}
	}

	return old, nil
}
