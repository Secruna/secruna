// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// pruneBackups removes unreferenced originals only in this transaction's install directories, after the
// manifest commits or rollback succeeds. The first originals referenced by any install remain for remove,
// as do the final recovery backups of a failed run. An incomplete rollback keeps every backup.
func pruneBackups(ctx context.Context, state string, ids []string, manifest *Manifest, recovery ...string) error {
	root, err := os.OpenRoot(state)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	keep := map[string]bool{}
	for _, path := range recovery {
		keep[filepath.Clean(path)] = true
	}
	for _, in := range manifest.Installs {
		for _, f := range in.Files {
			keep[filepath.Clean(f.BackupPath)] = true
		}
	}
	for _, id := range ids {
		if !filepath.IsLocal(id) || filepath.Base(id) != id || id == "." {
			return errors.New("invalid backup directory")
		}
		dir := filepath.Join("backups", id)
		var before fs.FileInfo
		for _, p := range []string{"backups", dir} {
			info, err := root.Lstat(p)
			if errors.Is(err, fs.ErrNotExist) {
				break
			}
			if err != nil || !info.IsDir() {
				return errors.New("backup directory is not a regular directory")
			}
			before = info
		}
		directory, err := root.OpenRoot(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		after, err := directory.Stat(".")
		if err == nil && !os.SameFile(before, after) {
			err = errors.New("backup directory changed while it was opened")
		}
		if err == nil {
			err = pruneBackupFiles(ctx, directory, filepath.Join(state, dir), keep)
		}
		_ = directory.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func pruneBackupFiles(ctx context.Context, dir *os.Root, path string, keep map[string]bool) error {
	f, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	for {
		entries, readErr := f.ReadDir(128)
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			name := entry.Name()
			sum, err := hex.DecodeString(strings.TrimSuffix(name, ".orig"))
			if err != nil || len(sum) != 6 || !strings.HasSuffix(name, ".orig") || !entry.Type().IsRegular() || keep[filepath.Join(path, name)] {
				continue
			}
			if err := dir.Remove(name); err != nil {
				return err
			}
		}
		if errors.Is(readErr, io.EOF) {
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}

// write runs §11.1 step 7 for one file: byte-exact backup into backups, re-check of the original (re-planned at
// most three times), temporary file, fsync, rename, directory fsync, re-read and validation.
func (o *op) write(ctx context.Context, opt Options, backups string) error {
	if err := o.validateData(ctx, o.next); err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		if o.exists {
			o.backup = filepath.Join(backups, sha256Hex(o.orig)[:12]+".orig")
			err := opt.fault(stepBackup, o.plan.Path)
			if err == nil {
				err = os.MkdirAll(backups, 0o700)
			}
			if err == nil {
				err = atomicWrite(o.backup, o.orig, 0o600)
			}
			if err != nil {
				return fmt.Errorf("backup: %w", err)
			}
		}
		if err := opt.fault(stepRecheck, o.target); err != nil {
			return fmt.Errorf("re-check: %w", err)
		}
		if o.unchanged() {
			break
		}
		if attempt == retries {
			return errors.New("the file kept changing while Guard wrote it; try again")
		}
		if err := o.prepare(ctx); err != nil {
			return err
		}
	}
	var err error
	if o.dirs, err = mkdirs(filepath.Dir(o.target)); err != nil {
		return fmt.Errorf("create directory: %w", err)
	}
	if err := opt.fault(stepTemp, o.plan.Path); err != nil {
		return fmt.Errorf("temporary file: %w", err)
	}
	tmp, err := writeTemp(o.target, o.next, o.writeMode())
	if err != nil {
		return fmt.Errorf("temporary file: %w", err)
	}
	if err = opt.fault(stepRename, o.plan.Path); err == nil {
		err = o.recheck()
	}
	if err == nil {
		err = os.Rename(tmp, o.target)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename: %w", err)
	}
	o.renamed = true
	dir := filepath.Dir(o.target)
	if err = opt.fault(stepDirSync, dir); err == nil {
		err = syncDir(dir)
	}
	if err != nil {
		return fmt.Errorf("directory fsync: %w", err)
	}
	err = opt.fault(stepValidate, o.plan.Path)
	got, _, rerr := readNoFollow(o.target)
	if err == nil && rerr == nil && !bytes.Equal(got, o.next) {
		err = errors.New("the file differs from the written bytes")
	}
	if err = firstErr(err, rerr, o.validateData(ctx, got)); err != nil {
		return fmt.Errorf("validation after write: %w", err)
	}
	return nil
}

// recheck repeats the path check of §11.1 step 7.1 after the temporary file is written and before the rename
// (step 7.6), the created directories included; the file must still resolve to what prepare checked.
func (o *op) recheck() error {
	resolved, err := checkTarget(o.plan.Path, o.plan.Root, o.scope, o.dirs, o.owner)
	if err == nil && resolved != o.resolved {
		err = fmt.Errorf("%w: %s now resolves to %s; Guard does not write through it", ErrRefused, o.plan.Path, resolved)
	}
	return err
}

// firstErr returns the first non-nil error.
func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// unchanged reports whether the original is still what prepare read (§11.1 step 7.5).
func (o *op) unchanged() bool {
	if !o.exists {
		_, err := os.Lstat(o.target)
		return errors.Is(err, fs.ErrNotExist)
	}
	now, info, err := readNoFollow(o.target)
	return err == nil && info.ModTime().Equal(o.mtime) && bytes.Equal(now, o.orig)
}

// readNoFollow reads a regular file of at most maxFileSize without following a link at its final component: the
// opened file must be the one lstat names (the portable form of O_NOFOLLOW, §11.1 step 7.1).
func readNoFollow(path string) ([]byte, fs.FileInfo, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() || before.Size() > maxFileSize {
		return nil, nil, errors.New("not a regular file within the size limit")
	}
	f, err := os.Open(path) //nolint:gosec // G304: a checked client configuration path.
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) {
		return nil, nil, errors.New("the file changed or became a link while it was opened")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err == nil && len(data) > maxFileSize {
		err = errors.New("not a regular file within the size limit")
	}
	return data, info, err
}

// rollback restores every renamed file in reverse order from its backup file, or from the original read at step
// 7.1 when the backup no longer holds those bytes, deletes created files and empty created directories, and wraps
// cause in ErrRolledBack (§11.1 step 8). fault learns the source of each restore.
func rollback(ops []*op, cause error, fault func(step, path string) error) error {
	var failed []error
	for _, o := range slices.Backward(ops) {
		if o.renamed {
			var err error
			if !o.exists {
				err = os.Remove(o.target)
			} else if err = atomicWrite(o.target, o.restoreBytes(fault), o.mode); err == nil {
				_ = os.Chtimes(o.target, o.mtime, o.mtime)
			}
			if err != nil {
				failed = append(failed, fmt.Errorf("%s (backup %s): %w", o.plan.Path, o.backup, err))
				continue
			}
			o.renamed = false
		}
		for _, d := range slices.Backward(o.dirs) {
			_ = os.Remove(d) // only an empty directory is removed
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("apply failed and a file could not be restored: %w; restore failed: %w", cause, errors.Join(failed...))
	}
	return fmt.Errorf("%w: %w", ErrRolledBack, cause)
}

// restoreBytes is the backup file's content when its SHA-256 is the original's, else the original read at step 7.1.
func (o *op) restoreBytes(fault func(step, path string) error) []byte {
	data, err := os.ReadFile(o.backup)
	if err != nil || sha256Hex(data) != sha256Hex(o.orig) {
		_ = fault(stepRestore, "memory")
		return o.orig
	}
	_ = fault(stepRestore, "backup")
	return data
}

// writeManifest replaces applied.json atomically (§11.1 step 9). When an error follows the rename (the directory
// fsync), the earlier manifest is put back with its mtime, or the new one removed, so that no manifest describes
// the files rollback restores (§11.1 step 8).
func writeManifest(path string, data []byte, fault func(step, path string) error) error {
	old, oerr := os.ReadFile(path) //nolint:gosec // G304: the designed manifest path.
	info, ierr := os.Stat(path)
	if oerr != nil && !errors.Is(oerr, fs.ErrNotExist) || oerr == nil && ierr != nil {
		return firstErr(oerr, ierr)
	}
	err := atomicWrite(path, data, 0o600)
	if err == nil {
		err = fault(stepManifest, path)
	}
	if err == nil {
		return nil
	}
	if now, nerr := os.ReadFile(path); nerr == nil && bytes.Equal(now, data) { //nolint:gosec // G304: as above.
		undo := os.Remove(path)
		if oerr == nil {
			if undo = atomicWrite(path, old, 0o600); undo == nil {
				undo = os.Chtimes(path, info.ModTime(), info.ModTime())
			}
		}
		if undo != nil {
			return fmt.Errorf("%w; the earlier manifest could not be put back: %w", err, undo)
		}
	}
	return err
}

// mkdirs creates the missing directories of dir and returns them, deepest last.
func mkdirs(dir string) ([]string, error) {
	var missing []string
	for d := dir; filepath.Dir(d) != d; d = filepath.Dir(d) {
		if _, err := os.Lstat(d); !errors.Is(err, fs.ErrNotExist) {
			break
		}
		missing = append([]string{d}, missing...)
	}
	return missing, os.MkdirAll(dir, 0o755) //nolint:gosec // G301: client configuration directories are user-readable.
}

// writeTemp writes data with mode to a new fsynced temporary file beside target (CreateTemp: O_EXCL, random name).
func writeTemp(target string, data []byte, mode fs.FileMode) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(target), filepath.Base(target)+".secruna-tmp-*")
	if err != nil {
		return "", err
	}
	if err := fill(f, data, mode); err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// tempFile is the part of *os.File that fill uses.
type tempFile interface {
	io.WriteCloser
	Chmod(mode fs.FileMode) error
	Sync() error
}

// fill writes data with mode to f and fsyncs it, stops at the first failure and always closes f.
func fill(f tempFile, data []byte, mode fs.FileMode) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Chmod(mode) // the umask must not change the original mode
	}
	if err == nil {
		err = f.Sync()
	}
	return firstErr(err, f.Close())
}

// atomicWrite replaces path with data: temporary file, fsync, rename, directory fsync.
func atomicWrite(path string, data []byte, mode fs.FileMode) error {
	tmp, err := writeTemp(path, data, mode)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil { //nolint:gosec // G703: tmp is CreateTemp's name beside path, a designed state path or a checked client path.
		_ = os.Remove(tmp) //nolint:gosec // G703: as above.
		return err
	}
	return syncDir(filepath.Dir(path))
}
