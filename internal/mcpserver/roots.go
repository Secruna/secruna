// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpserver

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
)

type roots struct {
	dirs []*os.Root
	open func(*os.Root, string) (*os.Root, error)
}

func openRoots(ctx context.Context, paths []string) (*roots, error) {
	r := &roots{open: (*os.Root).OpenRoot}
	if len(paths) == 0 {
		paths = []string{"."}
	}
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err == nil {
			abs, err = filepath.EvalSymlinks(abs)
		}
		if err != nil || ctx.Err() != nil {
			r.close()
			return nil, errors.New("roots_invalid")
		}
		root, err := os.OpenRoot(abs)
		if err != nil {
			r.close()
			return nil, errors.New("roots_invalid")
		}
		r.dirs = append(r.dirs, root)
	}
	return r, nil
}

func (r *roots) close() {
	for _, root := range r.dirs {
		_ = root.Close()
	}
}

func within(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	return err == nil && filepath.IsLocal(rel)
}

func (r *roots) resolve(ctx context.Context, p string) (*os.Root, error) {
	if p == "" || len(p) > 4096 || ctx.Err() != nil {
		return nil, errors.New("path_outside_roots")
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(r.dirs[0].Name(), p)
	}
	p, err := filepath.EvalSymlinks(filepath.Clean(p))
	if err == nil {
		for _, root := range r.dirs {
			if within(root.Name(), p) {
				rel, err := filepath.Rel(root.Name(), p)
				if err != nil {
					break
				}
				opened, err := r.open(root, rel)
				if err == nil {
					return opened, nil
				}
				break
			}
		}
	}
	return nil, errors.New("path_outside_roots")
}

// The engine searches ancestors and follows Git metadata references. Until it
// accepts an os.Root, refuse layouts that could expand the requested boundary.
func repository(ctx context.Context, root *os.Root) bool {
	fi, err := root.Lstat(".git")
	if err != nil || !fi.IsDir() || ctx.Err() != nil {
		return false
	}
	f, err := root.Open(".git")
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	entries, err := f.ReadDir(4097)
	if (err != nil && !errors.Is(err, io.EOF)) || len(entries) > 4096 {
		return false
	}
	for _, entry := range entries {
		if entry.Name() == "commondir" || entry.Type()&os.ModeSymlink != 0 || (!entry.IsDir() && !entry.Type().IsRegular()) {
			return false
		}
	}
	return true
}
