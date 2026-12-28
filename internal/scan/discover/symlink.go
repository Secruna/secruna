// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/secruna/secruna/internal/platform/paths"
)

// The diagnostic codes of the symbolic-link policy (scan-engine §2.5 step
// 9 and §3.3).
const (
	// DiagSymlinkOutsideRoot is a link that was not followed; Detail is the
	// target class (outside_root, absolute or dangling), never the target path.
	DiagSymlinkOutsideRoot = "symlink_outside_root"
	// DiagSymlinkDirSkipped is a link to a directory at a discovery location.
	DiagSymlinkDirSkipped = "symlink_dir_skipped"
	// DiagSymlinkFollowed is a followed link of a user-scope file.
	DiagSymlinkFollowed = "symlink_followed"
)

// linkFS is the access the link policy needs besides walkFS. Stat follows
// links inside the root and refuses every path that leaves it.
type linkFS interface {
	walkFS
	Readlink(name string) (string, error)
	Stat(name string) (fs.FileInfo, error)
}

func (f rootFS) Readlink(name string) (string, error) { return f.r.Readlink(filepath.FromSlash(name)) }

// Stat follows links inside the root. On Windows, os.Root.Stat of a link
// whose target names the directory that holds the link (sub/self -> . or
// sub/self -> ../sub) indexes past the end of its path components and
// panics; that target is the parent directory, so the parent is stated.
func (f rootFS) Stat(name string) (fs.FileInfo, error) {
	name = filepath.FromSlash(name)
	if fi, ok, err := rootStat(f.r, name); ok {
		return fi, err
	}
	return f.r.Stat(filepath.Dir(name))
}

// rootStat is r.Stat(name); ok is false when the os.Root resolution
// panicked.
func rootStat(r *os.Root, name string) (fi fs.FileInfo, ok bool, err error) {
	defer func() {
		if recover() != nil {
			fi, ok, err = nil, false, nil
		}
	}()
	fi, err = r.Stat(name)
	return fi, true, err
}

// WalkWithLinks is Walk plus the symbolic-link policy of scan-engine §2.5
// step 9 (FR-1.20, SEC-11). No link is followed out of the unit root:
//
//   - a link to a directory is never followed; it yields symlink_dir_skipped
//     when its path is a discovery location;
//   - a link whose path matches a candidate pattern and whose target is a
//     regular file inside the root is read through the os.Root and reported
//     at the link's path (Symlink set, LinkTarget LinkInside, the size of the
//     target), also when the target lies in a directory the walk skips or in a
//     nested work tree: a client that reads the link gets that content;
//   - any non-excluded link whose target is absolute, leaves the root or
//     cannot be resolved (dangling, a loop) is
//     not followed: it yields symlink_outside_root with the target class in
//     Detail, and a candidate is listed with Refused set; a link that git
//     does not track is no candidate of a tracked-only row.
//
// Only candidate file contents are read. Files and Diagnostics stay in walk order.
func (w *Walker) WalkWithLinks(ctx context.Context, u Unit) (WalkResult, error) {
	root, err := os.OpenRoot(u.Root)
	if err != nil {
		return WalkResult{}, fmt.Errorf("discover: open unit root: %w", err)
	}
	defer func() { _ = root.Close() }()
	return w.walkLinks(ctx, rootFS{root}, u)
}

// linkRecorder notes the symbolic links of every directory the walk reads.
type linkRecorder struct {
	linkFS
	links []string
}

func (r *linkRecorder) ReadDir(name string, n int) ([]fs.DirEntry, error) {
	ents, err := r.linkFS.ReadDir(name, n)
	// n is one more than the entry budget the walk has left: a listing that
	// fills it is partial, in directory order, and stops the walk there.
	if n > 0 && len(ents) >= n {
		return ents, err
	}
	for _, e := range ents {
		if e.Type()&fs.ModeSymlink != 0 {
			r.links = append(r.links, join(name, e.Name()))
		}
	}
	return ents, err
}

// followFS shows the candidate reader the target of a link: its Lstat is the
// Stat of the root, which follows links inside the root only.
type followFS struct{ linkFS }

func (f followFS) Lstat(name string) (fs.FileInfo, error) { return f.Stat(name) }

// walkLinks walks u, then applies the policy to the links the walk passed.
func (w *Walker) walkLinks(ctx context.Context, fsys linkFS, u Unit) (WalkResult, error) {
	rec := &linkRecorder{linkFS: fsys}
	st, err := w.scan(ctx, rec, u)
	if err != nil {
		return WalkResult{}, err
	}
	follow := followFS{fsys}
	st.fsys = follow
	for _, p := range rec.links {
		if err := w.link(st, fsys, p); err != nil {
			return WalkResult{}, err
		}
	}
	if len(rec.links) > 0 {
		files, diags := st.res.Files, st.res.Diagnostics
		sort.SliceStable(files, func(i, j int) bool { return walkBefore(files[i].Path, files[j].Path) })
		sort.SliceStable(diags, func(i, j int) bool { return walkBefore(diags[i].Path, diags[j].Path) })
	}
	st.fsys = fsys
	return w.finish(st, follow)
}

// walkBefore orders two unit-relative paths as the walk visits them:
// depth-first, in byte order of the entry names.
func walkBefore(a, b string) bool {
	return strings.ReplaceAll(a, "/", "\x00") < strings.ReplaceAll(b, "/", "\x00")
}

// link applies the policy to the link at p.
func (w *Walker) link(st *walkState, fsys linkFS, p string) error {
	if err := st.ctx.Err(); err != nil {
		return err
	}
	i, location := w.matchIndex(p), w.isLocation(p)
	if w.excluded(p) {
		return nil
	}
	if i >= 0 && w.untracked(p, w.patterns[i]) {
		i = -1 // no candidate; the link itself is still reported
	}
	fi, err := fsys.Lstat(p)
	if errors.Is(err, fs.ErrPermission) {
		st.diag(DiagPermissionDenied, p, "")
		if i >= 0 {
			st.res.Files = append(st.res.Files, File{
				Candidate: Candidate{Path: p, Pattern: w.patterns[i]}, Refused: DiagPermissionDenied,
			})
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("discover: lstat recorded link %s: %w", p, err)
	}
	if fi.Mode()&fs.ModeSymlink == 0 {
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: %s is no longer a link or regular file", errChanged, p)
		}
		st.res.FilesExamined++
		if i >= 0 {
			return w.candidate(st, p, w.patterns[i])
		}
		return nil
	}
	switch class := classify(fsys, p); {
	case class == LinkDirectory:
		if location {
			st.diag(DiagSymlinkDirSkipped, p, "")
		}
	case class == "":
		// The target is inside the root and is neither a file nor a
		// directory: like such an entry itself, it is no candidate.
	case class != LinkInside:
		st.diag(DiagSymlinkOutsideRoot, p, string(class))
		if i >= 0 {
			c := Candidate{Path: p, Pattern: w.patterns[i], Mode: fi.Mode(), Symlink: true, LinkTarget: class}
			st.res.Files = append(st.res.Files, File{Candidate: c, Refused: DiagSymlinkOutsideRoot})
		}
	case i >= 0:
		n := len(st.res.Files)
		if err := w.candidate(st, p, w.patterns[i]); err != nil {
			return err
		}
		st.res.FilesExamined++
		if len(st.res.Files) > n {
			c := &st.res.Files[n].Candidate
			c.Symlink, c.LinkTarget, c.Mode = true, LinkInside, fi.Mode()
		}
	}
	return nil
}

// classify names the target class of the link at p without leaving the root:
// only the link itself is read, and the root resolves it. An absolute target
// is never resolved. LinkDangling is every target that cannot be resolved
// (missing, a loop, a chain longer than the root follows); "" is a target
// inside the root that is neither a regular file nor a directory.
func classify(fsys linkFS, p string) LinkTarget {
	target, err := fsys.Readlink(p)
	if err != nil {
		return LinkDangling
	}
	if filepath.IsAbs(target) || strings.HasPrefix(target, "/") || strings.HasPrefix(target, `\`) {
		return LinkAbsolute
	}
	fi, err := fsys.Stat(p)
	switch {
	case err == nil && fi.IsDir():
		return LinkDirectory
	case err == nil && fi.Mode().IsRegular():
		return LinkInside
	case err == nil:
		return ""
	}
	return unresolvedLinkClass(fsys, p)
}

// unresolvedLinkClass distinguishes an escape from an unresolved target
// without depending on os.Root's unexported error text. Resolve one component
// at a time: cleaning a target up front would hide an out-and-back escape or
// incorrectly collapse a directory link followed by "..". Every lookup still
// uses the root; this classification never authorizes a content read.
func unresolvedLinkClass(fsys linkFS, p string) LinkTarget {
	pending := strings.Split(filepath.ToSlash(p), "/")
	var resolved []string
	links := 0
	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			if len(resolved) == 0 {
				return LinkOutside
			}
			resolved = resolved[:len(resolved)-1]
			continue
		}
		name := strings.Join(append(resolved, part), "/")
		fi, err := fsys.Lstat(name)
		if err != nil {
			return LinkDangling
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			// A fixed budget also bounds loops and growing link expansions.
			links++
			if links > 40 {
				return LinkDangling
			}
			target, err := fsys.Readlink(name)
			if err != nil {
				return LinkDangling
			}
			if filepath.IsAbs(target) || filepath.VolumeName(target) != "" || strings.HasPrefix(target, "/") || strings.HasPrefix(target, `\`) {
				return LinkOutside
			}
			pending = append(strings.Split(filepath.ToSlash(target), "/"), pending...)
			continue
		}
		if len(pending) > 0 && !fi.IsDir() {
			return LinkDangling
		}
		resolved = append(resolved, part)
	}
	// Stat already refused the path (for example, too many links or a race).
	return LinkDangling
}

// errUserFileTooLarge is a user-scope file above MaxCandidateBytes.
var errUserFileTooLarge = errors.New("discover: user-scope file is larger than the candidate size limit")

// OpenUser opens the user-scope file at the absolute path name after
// filepath.EvalSymlinks (scan-engine §2.5): a user-scope link is followed,
// because the files belong to the same user. The diagnostic is
// symlink_followed at the logical path of name when a link was followed, on
// any segment of the path, and nil otherwise; it never names the target. Only
// a regular file of at most MaxCandidateBytes is returned, and a read past that
// size fails. Errors name the logical path (scan-engine §5.3).
func OpenUser(ctx context.Context, r *paths.Resolver, name string) (io.ReadCloser, *WalkDiagnostic, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if !filepath.IsAbs(name) {
		return nil, nil, errors.New("discover: user-scope path is not absolute")
	}
	name = filepath.Clean(name)
	logical := r.Logical(name)
	resolved, err := filepath.EvalSymlinks(name)
	if err != nil {
		return nil, nil, fmt.Errorf("discover: resolve user-scope file %s: %w", logical, withoutPath(err))
	}
	fi, err := os.Lstat(resolved)
	if err != nil {
		return nil, nil, fmt.Errorf("discover: lstat user-scope file %s: %w", logical, withoutPath(err))
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("discover: user-scope path %s is not a regular file", logical)
	}
	if fi.Size() > MaxCandidateBytes {
		return nil, nil, fmt.Errorf("%w: %s", errUserFileTooLarge, logical)
	}
	f, err := openChecked(resolved, fi)
	if err != nil {
		return nil, nil, fmt.Errorf("discover: open user-scope file %s: %w", logical, withoutPath(err))
	}
	uf := &userFile{f: f, left: MaxCandidateBytes}
	if resolved == name {
		return uf, nil, nil
	}
	return uf, &WalkDiagnostic{Code: DiagSymlinkFollowed, Path: logical}, nil
}

// withoutPath drops the absolute path of a *fs.PathError and keeps its cause
// for errors.Is.
func withoutPath(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// openChecked opens name and refuses it unless it is the file that checked
// describes, so nothing swapped in after the check is read. The open itself
// can still wait: a FIFO swapped in between the check and the open blocks it
// until a writer appears, because a non-blocking open needs package syscall,
// which this package does not import.
func openChecked(name string, checked fs.FileInfo) (*os.File, error) {
	f, err := os.Open(filepath.Clean(name))
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || !os.SameFile(checked, fi) {
		_ = f.Close()
		return nil, errChanged
	}
	return f, nil
}

// userFile reads at most left bytes of f. A file that holds more fails with
// errUserFileTooLarge instead of ending early.
type userFile struct {
	f    *os.File
	left int64 // -1 after the limit was passed
}

func (u *userFile) Read(p []byte) (int, error) {
	if u.left < 0 {
		return 0, errUserFileTooLarge
	}
	if int64(len(p)) > u.left+1 {
		p = p[:u.left+1]
	}
	n, err := u.f.Read(p)
	if int64(n) > u.left {
		n, u.left = int(u.left), -1
		return n, errUserFileTooLarge
	}
	u.left -= int64(n)
	return n, err
}

func (u *userFile) Close() error { return u.f.Close() }
