// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"context"
	"os"

	"github.com/secruna/secruna/internal/platform/fslock"
)

// Prune deletes under the lock the daily files older than log.retention_days except the newest,
// after writing state/chain-anchor.json from the last record deleted (§8.7; the upload-pending
// rule is not implemented). It returns the deleted names in date order; errors wrap ErrNotWritable.
func (l *Log) Prune(ctx context.Context) ([]string, error) {
	lk, err := fslock.Acquire(ctx, l.path(eventsDir, lockFile), l.cfg.Lock)
	if err != nil {
		return nil, notWritable("lock", err)
	}

	deleted, err := l.pruneLocked()
	l.pruneTmp()

	if rerr := lk.Release(); rerr != nil && err == nil {
		err = notWritable("unlock", rerr)
	}

	return deleted, err
}

func (l *Log) pruneLocked() ([]string, error) {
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

	// The anchor is the last record of the newest file deleted; an empty file adds none.
	for i := len(old) - 1; i >= 0; i-- {
		line, _, _, err := lastLine(l.path(eventsDir, old[i]), false)
		if err != nil {
			return nil, notWritable("prune "+old[i], err)
		}

		if line == nil {
			continue
		}

		rec, _, err := adopt(line)
		if err != nil {
			return nil, notWritable("prune "+old[i], err)
		}

		a := anchor{ChainID: l.cfg.ChainID, Seq: rec.Seq, Hash: rec.Hash, PrunedThroughFile: old[len(old)-1]}
		if err := l.replace(anchorFile, a); err != nil {
			return nil, err
		}

		break
	}

	for i, f := range old {
		if err := os.Remove(l.path(eventsDir, f)); err != nil {
			return old[:i], notWritable("delete "+f, err)
		}
	}

	return old, nil
}
