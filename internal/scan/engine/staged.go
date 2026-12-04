// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"errors"
	"io/fs"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
)

// readStaged applies the same object verification and limits as discovery to
// auxiliary scripts, local actions and reusable workflows (§2.8). It never
// falls back to working bytes on a refusal; callers record unparsed input.
func readStaged(ctx context.Context, w *discover.Walker, u discover.Unit, idx gitindex.Index, working func(string, int64) ([]byte, error)) func(string, int64) ([]byte, error) {
	return func(name string, limit int64) ([]byte, error) {
		if !fs.ValidPath(name) || idx.Tracked(name) != gitindex.TrackedTrue || limit <= 0 {
			return nil, errors.New("engine: staged auxiliary file unavailable")
		}
		data, err := working(name, limit)
		if err != nil || int64(len(data)) > limit {
			// nil means "no working bytes": Staged skips the blob-id
			// comparison for nil content (it never hashes nil as the empty
			// blob) and reads the loose object under the same limit. A nil
			// result is refused below as well.
			data = nil
		}
		wr := w.Staged(ctx, u, idx, discover.WalkResult{Files: []discover.File{{
			Path: name, Pattern: discover.Pattern{MaxBytes: limit}, Content: data,
		}}})
		if len(wr.Files) != 1 || wr.Files[0].Unread || wr.Files[0].Refused != "" || wr.Files[0].Content == nil {
			return nil, errors.New("engine: staged auxiliary file unreadable")
		}
		return wr.Files[0].Content, nil
	}
}
