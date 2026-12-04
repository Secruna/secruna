// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
)

// write runs §11.1 step 7 for one file: byte-exact backup into backups, re-check of the original (re-planned at
// most three times), temporary file, fsync, rename, directory fsync, re-read and validation.
func (o *op) write(ctx context.Context, opt Options, backups string) error {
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
	tmp, err := writeTemp(o.target, o.next, o.mode)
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
	err = firstErr(syncDir(filepath.Dir(o.target)), opt.fault(stepValidate, o.plan.Path))
	got, rerr := os.ReadFile(o.target)
	if err == nil && rerr == nil && !bytes.Equal(got, o.next) {
		err = errors.New("the file differs from the written bytes")
	}
	if err = firstErr(err, rerr, validate(ctx, got)); err != nil {
		return fmt.Errorf("directory fsync or validation after write: %w", err)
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
	info, err := os.Lstat(o.target)
	if !o.exists {
		return errors.Is(err, fs.ErrNotExist)
	}
	now, rerr := os.ReadFile(o.target)
	return err == nil && rerr == nil && info.ModTime().Equal(o.mtime) && bytes.Equal(now, o.orig)
}

// rollback restores every renamed file in reverse order from its original bytes (backed up before), deletes
// created files and empty created directories, and wraps cause in ErrRolledBack (§11.1 step 8).
func rollback(ops []*op, cause error) error {
	var failed []error
	for _, o := range slices.Backward(ops) {
		if o.renamed {
			var err error
			if !o.exists {
				err = os.Remove(o.target)
			} else if err = atomicWrite(o.target, o.orig, o.mode); err == nil {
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
	_, err = f.Write(data)
	err = firstErr(err, f.Chmod(mode), f.Sync(), f.Close()) // Chmod: the umask must not change the original mode
	if err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// atomicWrite replaces path with data: temporary file, fsync, rename, directory fsync.
func atomicWrite(path string, data []byte, mode fs.FileMode) error {
	tmp, err := writeTemp(path, data, mode)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: the directory of a designed path.
	if err != nil {
		return err
	}
	return firstErr(d.Sync(), d.Close())
}
