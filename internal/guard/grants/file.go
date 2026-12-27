// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package grants

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// maxRecord bounds a record file.
const maxRecord = 64 << 10

// read loads the record at path; an absent file is fs.ErrNotExist.
func read(ctx context.Context, path string) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	f, err := os.Open(path) //nolint:gosec // G304: paths are built from validated ids under the store.
	if errors.Is(err, fs.ErrNotExist) {
		return Record{}, fs.ErrNotExist
	}
	if err != nil {
		return Record{}, errors.New("grants: store not readable")
	}
	defer func() { _ = f.Close() }() // read-only
	raw, err := io.ReadAll(io.LimitReader(f, maxRecord+1))
	var rec Record
	if err != nil || len(raw) > maxRecord || json.Unmarshal(raw, &rec) != nil {
		return Record{}, errors.New("grants: invalid record")
	}
	return rec, nil
}

// makeDir creates dir, a directory of the store, and sets it and its parent, state/grants, to
// mode 0700, also when they exist with another mode.
func makeDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return errors.New("grants: store not writable")
	}
	for _, d := range []string{filepath.Dir(dir), dir} {
		if err := os.Chmod(d, 0o700); err != nil { //nolint:gosec // G302: a directory needs x.
			return errors.New("grants: store not writable")
		}
	}
	return nil
}

// write stores rec at path through a temporary file in the same directory (mode 0700). With
// replace it renames over an existing file; without, it links the file into place and returns
// fs.ErrExist when path exists.
func write(ctx context.Context, path string, rec Record, replace bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("grants: encode: %w", err)
	}
	if err := makeDir(filepath.Dir(path)); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return errors.New("grants: store not writable")
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, werr := f.Write(raw)
	if err := errors.Join(werr, f.Sync(), f.Close()); err != nil {
		return errors.New("grants: store not writable")
	}
	if replace {
		err = os.Rename(f.Name(), path)
	} else {
		err = os.Link(f.Name(), path)
	}
	switch {
	case errors.Is(err, fs.ErrExist):
		return fs.ErrExist
	case err != nil:
		return errors.New("grants: store not writable")
	}
	return nil
}
