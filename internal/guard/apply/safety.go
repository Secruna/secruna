// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxHops     = 255 // the components resolve and nearest walk up to an existing ancestor
	maxLinkHops = 40  // the symbolic links resolve follows for one path (§11.1 step 7.1)
)

// checkTarget is the path check of guard-runtime §11.1 step 7.1 for apply (SG-19, SEC-33). It returns the file
// that path resolves to, every link followed. The resolved file must lie inside the expected configuration root —
// root with its parent's links resolved and root itself not a link out of place. A followed link's target must
// belong to the invoking user (user and project) or to root (system); a link among the root's ancestors must point
// to a directory of root or of the invoking user (parentLinks). At system scope every existing directory from the
// root's parent down to the file, and every directory in created, must be owned by root (or by this process) and
// not writable by group or others. Anything else, including what cannot be resolved, refuses.
func checkTarget(path, root, scope string, created []string, owner func(fs.FileInfo) (int, bool)) (string, error) {
	if owner == nil {
		owner = fileOwner
	}
	if !filepath.IsAbs(root) || !filepath.IsAbs(path) {
		return "", fmt.Errorf("%w: %s: no absolute configuration root", ErrRefused, path)
	}
	parent, err := resolve(filepath.Dir(root))
	if err != nil {
		return "", fmt.Errorf("%w: %s: the configuration root cannot be resolved", ErrRefused, path)
	}
	expected := filepath.Join(parent, filepath.Base(root))
	lexical, lerr := filepath.Rel(root, path)
	target, terr := resolve(path)
	rel, rerr := filepath.Rel(expected, target)
	if lerr != nil || !filepath.IsLocal(lexical) || terr != nil || rerr != nil || !filepath.IsLocal(rel) {
		shown := target
		if terr != nil {
			shown = "a target that cannot be resolved"
		}
		return "", fmt.Errorf("%w: %s is a symbolic link to %s, outside %s; Guard does not write through it", ErrRefused, path, shown, root)
	}
	system := scope == "system"
	if target != filepath.Join(expected, lexical) { // a link was followed: its target must be the right owner's
		info, err := os.Stat(nearest(target))
		uid, ok := 0, false
		if err == nil {
			uid, ok = owner(info)
		}
		if !ok || uid != os.Geteuid() && (!system || uid != 0) {
			return "", fmt.Errorf("%w: %s is a symbolic link to %s, which is not owned by %s; Guard does not write through it",
				ErrRefused, path, target, map[bool]string{false: "you", true: "root"}[system])
		}
	}
	if err := parentLinks(root, system, owner); err != nil {
		return "", fmt.Errorf("%w: %s: %w; Guard does not write through it", ErrRefused, path, err)
	}
	if !system {
		return target, nil
	}
	dirs := append([]string{}, created...)
	for d := filepath.Dir(target); ; d = filepath.Dir(d) {
		dirs = append(dirs, d)
		if d == expected || d == filepath.Dir(d) {
			break
		}
	}
	if p := filepath.Dir(expected); p != expected {
		dirs = append(dirs, p) // a parent that others may write lets them swap the root between runs
	}
	for _, d := range dirs {
		if _, err := os.Lstat(d); errors.Is(err, fs.ErrNotExist) {
			continue // created later, and checked again before the rename
		}
		if err := safeDir(d, owner); err != nil {
			return "", fmt.Errorf("%w: %s: %w", ErrRefused, d, err)
		}
	}
	return target, nil
}

// parentLinks checks every symbolic link among the ancestors of root: its target must be owned by root or by
// this process (only root at system scope), as /var -> /private/var on macOS is. A link to a directory of
// another user, or one whose owner or target cannot be read, refuses.
func parentLinks(root string, system bool, owner func(fs.FileInfo) (int, bool)) error {
	for a := filepath.Dir(root); ; a = filepath.Dir(a) {
		if info, err := os.Lstat(a); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s cannot be read", a)
		} else if err == nil && info.Mode()&fs.ModeSymlink != 0 {
			r, err := filepath.EvalSymlinks(a)
			var ti fs.FileInfo
			if err == nil {
				ti, err = os.Stat(r)
			}
			uid, ok := 0, false
			if err == nil {
				uid, ok = owner(ti)
			}
			if !ok || uid != 0 && (system || uid != os.Geteuid()) {
				return fmt.Errorf("%s is a symbolic link to a directory not owned by %s", a,
					map[bool]string{false: "you or root", true: "root"}[system])
			}
		}
		if filepath.Dir(a) == a {
			return nil
		}
	}
}

// safeDir refuses a system-scope directory that is a link, is owned by neither root nor this process, or that
// group or others may write (§11.1 step 7.1); the owner comes from owner, so that tests can play root.
func safeDir(dir string, owner func(fs.FileInfo) (int, bool)) error {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return errors.New("not a directory")
	}
	if uid, ok := owner(info); !ok || uid != 0 && uid != os.Geteuid() {
		return errors.New("not owned by root")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return errors.New("writable by group or others")
	}
	return nil
}

// resolve returns p with every link resolved: the longest existing prefix through EvalSymlinks, the missing rest
// appended. An existing link that cannot be resolved (dangling, a loop, more than maxLinkHops hops) is an error.
func resolve(p string) (string, error) {
	rest := ""
	for i := 0; i < maxHops; i++ {
		if _, err := os.Lstat(p); err == nil {
			r, err := filepath.EvalSymlinks(p)
			if err == nil {
				err = checkHops(p)
			}
			if err != nil {
				return "", err
			}
			return filepath.Join(r, rest), nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		if filepath.Dir(p) == p {
			break
		}
		rest = filepath.Join(filepath.Base(p), rest)
		p = filepath.Dir(p)
	}
	return "", errors.New("no existing ancestor")
}

// checkHops follows the links of every component of p, an existing absolute path, and refuses more than maxLinkHops;
// EvalSymlinks alone allows 255. What cannot be read is an error.
func checkHops(p string) error {
	const sep = string(filepath.Separator)
	split := func(p string) (string, []string) { // the volume root and the components below it
		vol := filepath.VolumeName(p)
		return vol + sep, strings.Split(filepath.ToSlash(p[len(vol):]), "/")
	}
	done, todo := split(p)
	for hops := 0; len(todo) > 0; {
		next := filepath.Join(done, todo[0]) // done has no link left, so Join may resolve ".."
		todo = todo[1:]
		info, err := os.Lstat(next)
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			done = next
			continue
		}
		if hops++; hops > maxLinkHops {
			return errors.New("too many symbolic links")
		}
		target, err := os.Readlink(next)
		if err != nil {
			return err
		}
		if !filepath.IsAbs(target) {
			target = done + sep + target // not Join: a ".." after a link must be resolved behind the link
		}
		root, parts := split(target)
		done, todo = root, append(parts, todo...)
	}
	return nil
}

// nearest returns p or its closest existing ancestor.
func nearest(p string) string {
	for i := 0; i < maxHops; i++ {
		if _, err := os.Lstat(p); err == nil || filepath.Dir(p) == p {
			return p
		}
		p = filepath.Dir(p)
	}
	return p
}
