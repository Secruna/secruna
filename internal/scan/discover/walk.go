// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/secruna/secruna/internal/scan/discover/gitindex"
)

// Limits of the repository walk (scan-engine §2.5 steps 3, 7 and 8).
const (
	// MaxWalkDepth is the deepest directory the walk enters, counted in path
	// segments from the unit root.
	MaxWalkDepth = 32
	// MaxWalkEntries is the number of directory entries visited per unit.
	MaxWalkEntries = 1_000_000
	// MaxCandidateBytes is the largest candidate that is read (5 MiB). The
	// scan configuration may lower it, never raise it.
	MaxCandidateBytes = 5 << 20
	// BinarySniffBytes is the prefix searched for a NUL byte (the git heuristic).
	BinarySniffBytes = 8000
)

// The diagnostic codes the walk emits (scan-engine §3.3). They are the
// strings of the parse package's codes; the engine maps them.
const (
	DiagWalkLimitReached = "walk_limit_reached"
	DiagFileTooLarge     = "file_too_large"
	DiagBinaryFile       = "binary_file"
	DiagInvalidUTF8      = "invalid_utf8"
	DiagPermissionDenied = "permission_denied"
)

// The incompleteness markers of a truncated walk (scan-engine §2.5 step 3).
const (
	// IncompleteWalkLimit is run.incomplete_reason of a truncated walk.
	IncompleteWalkLimit = "walk_limit_reached"
	// NotAssessedTreeTruncated is the unit's not_assessed reason, also when a
	// directory could not be read.
	NotAssessedTreeTruncated = "tree_truncated"
)

// ReasonGitStateUnknown is the not_assessed reason of a file whose git state
// is needed and unknown (scan-engine §2.7).
const ReasonGitStateUnknown = "git_state_unknown"

// WalkDiagnostic is a diagnostic of the walk. It names a unit-relative path
// and never carries file content.
type WalkDiagnostic struct {
	Code string `json:"code"`
	Path string `json:"path"`
	// Detail names the limit of walk_limit_reached ("depth" or "entries").
	Detail string `json:"detail,omitempty"`
}

// WalkConfig configures a Walker. The zero value walks with the built-in
// candidate table and the default limits.
type WalkConfig struct {
	// Patterns is the candidate table; nil means Patterns(). Paths are
	// doublestar globs over the unit-relative path.
	Patterns []Pattern
	// ExcludePaths is walk.exclude_paths: doublestar globs over unit-relative
	// paths whose directories and files are skipped.
	ExcludePaths []string
	// MaxFileBytes is walk.max_file_bytes; 0 or a larger value means
	// MaxCandidateBytes.
	MaxFileBytes int64
	// Tracked reports git_tracked for a unit-relative path (§2.7); nil means
	// unknown for every path.
	Tracked func(path string) gitindex.Tracked

	maxDepth   int // tests lower the limits; 0 means the constant
	maxEntries int
}

// File is one candidate found by the walk. Content is set only when the
// candidate was read and may be parsed; otherwise Refused names the
// diagnostic code that stopped it.
type File struct {
	Candidate
	// Content is the file content with a leading byte-order mark removed.
	Content []byte
	// Refused is the diagnostic code when the content is not to be parsed.
	Refused string
	// Unread reports a candidate listed by name whose content was
	// deliberately not read: a name-only row, or a tracked-only row while
	// the git state is unknown.
	Unread bool
	// NotAssessed is ReasonGitStateUnknown when the file is unread and the
	// git state that decides about it is unknown: a tracked-only row, or a
	// staged walk. It is empty for a name-only file that git tracks.
	NotAssessed string
}

// deferred reports a candidate that waits for the selection (finish): neither
// read, nor refused, nor unread by design.
func (f File) deferred() bool { return f.Content == nil && f.Refused == "" && !f.Unread }

// WalkResult is the outcome of walking one unit.
type WalkResult struct {
	// Files are the candidates in walk order (depth-first, byte order).
	Files []File
	// Diagnostics are in walk order.
	Diagnostics []WalkDiagnostic
	// FilesExamined counts the regular files visited, without excluded files
	// and those in skipped or unreadable directories.
	FilesExamined int
	// Complete is false when a walk limit stopped the walk or a directory
	// could not be read.
	Complete bool
	// IncompleteReason is IncompleteWalkLimit or DiagPermissionDenied when
	// Complete is false; a limit reached later replaces the latter.
	IncompleteReason string
	// NotAssessed is NotAssessedTreeTruncated when Complete is false.
	NotAssessed string
}

// Walker walks units with one compiled matcher, built once per run.
type Walker struct {
	patterns   []Pattern
	globs      []glob
	exclude    []glob
	locations  []string
	maxFile    int64
	maxDepth   int
	maxEntries int
	tracked    func(string) gitindex.Tracked
}

// NewWalker compiles the candidate patterns and exclusions of cfg once; a
// malformed pattern is an error, never an empty matcher.
func NewWalker(cfg WalkConfig) (*Walker, error) {
	w := &Walker{patterns: cfg.Patterns, maxFile: MaxCandidateBytes, maxDepth: MaxWalkDepth, maxEntries: MaxWalkEntries, tracked: cfg.Tracked}
	if w.patterns == nil {
		w.patterns = Patterns()
	}
	if cfg.MaxFileBytes > 0 && cfg.MaxFileBytes < MaxCandidateBytes {
		w.maxFile = cfg.MaxFileBytes
	}
	if cfg.maxDepth > 0 {
		w.maxDepth = cfg.maxDepth
	}
	if cfg.maxEntries > 0 {
		w.maxEntries = cfg.maxEntries
	}
	for _, p := range w.patterns {
		g, err := compileGlob(p.Path)
		if err != nil {
			return nil, fmt.Errorf("discover: candidate pattern: %w", err)
		}
		w.globs = append(w.globs, g)
		if l := literalDir(p.Path); l != "" {
			w.locations = append(w.locations, l)
		}
	}
	if len(cfg.ExcludePaths) > MaxExcludePaths {
		return nil, fmt.Errorf("discover: walk.exclude_paths holds more than %d entries", MaxExcludePaths)
	}
	for _, x := range cfg.ExcludePaths {
		g, err := compileGlob(x)
		if err != nil {
			return nil, fmt.Errorf("discover: walk.exclude_paths: %w", err)
		}
		w.exclude = append(w.exclude, g)
	}
	return w, nil
}

// Walk enumerates the files of u under u.Path through an os.Root at the unit
// root (scan-engine §2.5 steps 1, 3 to 8 and 10). Symbolic links are not
// followed and are no candidates here; WalkWithLinks adds step 9 and is the
// walk the scan engine uses.
func (w *Walker) Walk(ctx context.Context, u Unit) (WalkResult, error) {
	root, err := os.OpenRoot(u.Root)
	if err != nil {
		return WalkResult{}, fmt.Errorf("discover: open unit root: %w", err)
	}
	defer func() { _ = root.Close() }()
	return w.walk(ctx, rootFS{root}, u)
}

// walkFS is the file-system access the walk needs, by unit-relative /
// separated name. rootFS implements it on an os.Root; tests wrap it to count
// calls and to inject faults.
type walkFS interface {
	ReadDir(name string, n int) ([]fs.DirEntry, error)
	Lstat(name string) (fs.FileInfo, error)
	Open(name string) (io.ReadCloser, error)
}

type rootFS struct{ r *os.Root }

// nonblockFlag is O_NONBLOCK of the operating system goos, 0 where it is not
// known. The value is written out because this package imports no syscall.
func nonblockFlag(goos string) int {
	switch goos {
	case "linux":
		return 0x800
	case "darwin":
		return 0x4
	}
	return 0
}

// open opens name for reading without waiting for the writer of a named
// pipe; the caller checks what was opened.
func (f rootFS) open(name string) (*os.File, error) {
	return f.r.OpenFile(filepath.FromSlash(name), os.O_RDONLY|nonblockFlag(runtime.GOOS), 0)
}

func (f rootFS) ReadDir(name string, n int) ([]fs.DirEntry, error) {
	d, err := f.open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	return readDirN(d, n)
}

// errNoProgress is a listing that returned no entry and no error.
var errNoProgress = errors.New("discover: directory listing made no progress")

// dirReader is the part of *os.File that readDirN uses.
type dirReader interface {
	ReadDir(int) ([]fs.DirEntry, error)
}

// readDirN reads up to n entries, calling ReadDir until it has n or reaches
// the end: the os.File contract promises at most n per call, not n.
func readDirN(d dirReader, n int) ([]fs.DirEntry, error) {
	var out []fs.DirEntry
	for len(out) < n {
		ents, err := d.ReadDir(n - len(out))
		out = append(out, ents...)
		switch {
		case errors.Is(err, io.EOF):
			return out, nil
		case err != nil:
			return out, err
		case len(ents) == 0:
			return out, errNoProgress
		}
	}
	return out, nil
}

func (f rootFS) Lstat(name string) (fs.FileInfo, error) { return f.r.Lstat(filepath.FromSlash(name)) }

func (f rootFS) Open(name string) (io.ReadCloser, error) {
	file, err := f.open(name)
	if err != nil {
		return nil, err
	}
	return file, nil
}

type walkState struct {
	ctx     context.Context
	fsys    walkFS
	res     WalkResult
	entries int
	// start is the first directory of a repository walk; listed reports that
	// candidates come from a directory listing, so a candidate that vanishes
	// or changes type before it is read fails the unit.
	start  string
	listed bool
	// selected reports that the selection was made, so that the candidates
	// of SelectReferenced rows are read; before, they are only listed.
	selected bool
}

// errChanged is a candidate that changed between the listing and the read.
var errChanged = errors.New("discover: candidate changed during the walk")

// entryError fails the unit at a scanned path. The repository chooses that
// path, so the text quotes it and leaves out the raw copy of a
// *fs.PathError; the cause stays reachable for errors.Is and errors.As.
type entryError struct {
	what, path string
	err        error
}

func (e *entryError) Error() string {
	cause := e.err
	var pe *fs.PathError
	if errors.As(e.err, &pe) {
		cause = pe.Err
	}
	return fmt.Sprintf("discover: %s %q: %v", e.what, e.path, cause)
}

func (e *entryError) Unwrap() error { return e.err }

func (st *walkState) diag(code, p, detail string) {
	st.res.Diagnostics = append(st.res.Diagnostics, WalkDiagnostic{Code: code, Path: p, Detail: detail})
}

func (st *walkState) limit(p, which string) {
	st.diag(DiagWalkLimitReached, p, which)
	st.res.Complete = false
	st.res.IncompleteReason = IncompleteWalkLimit
	st.res.NotAssessed = NotAssessedTreeTruncated
}

// denied records a directory whose entries are unknown: the walk goes on, but
// its result is never complete.
func (st *walkState) denied(p string) {
	st.diag(DiagPermissionDenied, p, "")
	st.res.Complete = false
	st.res.IncompleteReason = DiagPermissionDenied
	st.res.NotAssessed = NotAssessedTreeTruncated
}

func (w *Walker) walk(ctx context.Context, fsys walkFS, u Unit) (WalkResult, error) {
	st, err := w.scan(ctx, fsys, u)
	if err != nil {
		return WalkResult{}, err
	}
	return w.finish(st, fsys)
}

// scan walks the directories of u. Its result still holds the files that the
// Select rules drop, and the candidates of SelectReferenced rows unread.
func (w *Walker) scan(ctx context.Context, fsys walkFS, u Unit) (*walkState, error) {
	st := &walkState{ctx: ctx, fsys: fsys, res: WalkResult{Files: []File{}, Complete: true}, start: ".", listed: true}
	depth := 0
	if u.Path != "" {
		st.start, depth = u.Path, strings.Count(u.Path, "/")+1
	}
	if _, err := w.dir(st, st.start, depth); err != nil {
		return nil, err
	}
	return st, nil
}

// finish applies the Select rules to the result of st and reads the selected
// candidates that were deferred: regular files through st.fsys, links through
// follow, which shows the target of a link inside the root.
func (w *Walker) finish(st *walkState, follow walkFS) (WalkResult, error) {
	res := st.res
	files, diags := selectFiles(res.Files, res.Diagnostics, w.patterns, workflowsUnseen(st))
	res.Files = files[:0:0]
	refused := false
	for _, f := range files {
		if !f.deferred() {
			res.Files = append(res.Files, f)
			continue
		}
		one := &walkState{ctx: st.ctx, fsys: st.fsys, listed: true, selected: true}
		if f.Symlink {
			one.fsys = follow
		}
		if err := w.candidate(one, f.Path, f.Pattern); err != nil {
			return WalkResult{}, err
		}
		for _, r := range one.res.Files {
			if f.Symlink {
				r.Symlink, r.LinkTarget, r.Mode = true, f.LinkTarget, f.Mode
			}
			res.Files = append(res.Files, r)
		}
		refused = refused || len(one.res.Diagnostics) > 0
		diags = append(diags, one.res.Diagnostics...)
	}
	if refused {
		sort.SliceStable(diags, func(i, j int) bool { return walkBefore(diags[i].Path, diags[j].Path) })
	}
	res.Diagnostics = diags
	return res, nil
}

func join(dir, name string) string {
	if dir == "." {
		return name
	}
	return dir + "/" + name
}

// dir walks one directory depth-first in byte order of entry names. It
// returns true when a limit stopped the walk.
func (w *Walker) dir(st *walkState, rel string, depth int) (bool, error) {
	if err := st.ctx.Err(); err != nil {
		return true, err
	}
	// At most one entry more than the budget is read, so memory stays
	// bounded. A directory that alone exceeds the budget stops the walk before
	// any of its entries is visited: a partial read is in directory order, and
	// visiting it would make the result depend on the file system.
	remaining := w.maxEntries - st.entries
	ents, err := st.fsys.ReadDir(rel, remaining+1)
	switch {
	case errors.Is(err, fs.ErrPermission) && rel == st.start:
		// Nothing of the unit could be read: no empty, complete result.
		return true, &entryError{"read unit root", rel, err}
	case errors.Is(err, fs.ErrPermission):
		st.denied(rel)
		return false, nil
	case err != nil && !errors.Is(err, io.EOF):
		return true, &entryError{"read directory", rel, err}
	case len(ents) > remaining:
		st.limit(rel, "entries")
		return true, nil
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	st.entries += len(ents)
	for _, e := range ents {
		p := join(rel, e.Name())
		switch t := e.Type(); {
		case t.IsDir():
			if w.skipDir(st.fsys, p, e.Name()) {
				continue
			}
			if depth+1 > w.maxDepth {
				st.limit(p, "depth")
				return true, nil
			}
			if stop, err := w.dir(st, p, depth+1); stop || err != nil {
				return stop, err
			}
		case t.IsRegular():
			if w.excluded(p) {
				continue
			}
			st.res.FilesExamined++
			if i := w.matchIndex(p); i >= 0 {
				if err := w.candidate(st, p, w.patterns[i]); err != nil {
					return true, err
				}
			}
		}
	}
	return false, nil
}

// matchIndex returns the first table row whose glob matches p, or -1.
func (w *Walker) matchIndex(p string) int {
	for i, g := range w.globs {
		if g.match(p) {
			return i
		}
	}
	return -1
}

// bom is the UTF-8 byte-order mark.
const bom = "\xef\xbb\xbf"

// gitTracked is git_tracked of p; Unknown without an index.
func (w *Walker) gitTracked(p string) gitindex.Tracked {
	if w.tracked == nil {
		return gitindex.TrackedUnknown
	}
	return w.tracked(p)
}

// untracked reports a file that is no candidate of pat, because pat takes
// tracked files only and git does not track p. An unknown state is not that.
func (w *Walker) untracked(p string, pat Pattern) bool {
	return pat.TrackedOnly && w.gitTracked(p) == gitindex.TrackedFalse
}

// candidate reads one candidate through the root (steps 7 and 8). An
// untracked file of a tracked-only row is no candidate; a name-only row, and
// a tracked-only row while the git state is unknown, is listed unread. A file
// of a SelectReferenced row is only listed here; finish reads it when it is
// selected.
func (w *Walker) candidate(st *walkState, p string, pat Pattern) error {
	if err := st.ctx.Err(); err != nil {
		return err
	}
	if w.untracked(p, pat) {
		return nil
	}
	if pat.Select == SelectReferenced && !st.selected {
		st.res.Files = append(st.res.Files, File{Candidate: Candidate{Path: p, Pattern: pat}})
		return nil
	}
	unknown := ""
	if pat.TrackedOnly && w.gitTracked(p) != gitindex.TrackedTrue {
		unknown = ReasonGitStateUnknown
	}
	fi, err := st.fsys.Lstat(p)
	if err != nil {
		return w.readErr(st, p, Candidate{Path: p, Pattern: pat}, err)
	}
	c := Candidate{Path: p, Pattern: pat, Size: fi.Size(), Mode: fi.Mode()}
	if !fi.Mode().IsRegular() {
		if st.listed {
			return &entryError{"candidate is no regular file", p, errChanged}
		}
		return nil
	}
	if pat.NameOnly || unknown != "" {
		st.res.Files = append(st.res.Files, File{Candidate: c, Unread: true, NotAssessed: unknown})
		return nil
	}
	maxFile := w.maxFile
	if pat.MaxBytes > 0 && pat.MaxBytes < maxFile {
		maxFile = pat.MaxBytes
	}
	if fi.Size() > maxFile {
		st.refuse(c, DiagFileTooLarge)
		return nil
	}
	f, err := st.fsys.Open(p)
	if err != nil {
		return w.readErr(st, p, c, err)
	}
	// What was opened must still be a regular file: a FIFO or a device
	// swapped in after Lstat is never read.
	s, ok := f.(interface{ Stat() (fs.FileInfo, error) })
	if !ok {
		_ = f.Close()
		return &entryError{"candidate cannot be checked after open", p, errChanged}
	}
	if ofi, err := s.Stat(); err != nil || !ofi.Mode().IsRegular() {
		_ = f.Close()
		return &entryError{"candidate is no regular file after open", p, errors.Join(errChanged, err)}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	_ = f.Close()
	if err != nil {
		return w.readErr(st, p, c, err)
	}
	switch {
	case int64(len(data)) > maxFile:
		st.refuse(c, DiagFileTooLarge)
	case bytes.IndexByte(data[:min(len(data), BinarySniffBytes)], 0) >= 0:
		st.refuse(c, DiagBinaryFile)
	case !utf8.Valid(data):
		st.refuse(c, DiagInvalidUTF8)
	default:
		st.res.Files = append(st.res.Files, File{Candidate: c, Content: append([]byte{}, bytes.TrimPrefix(data, []byte(bom))...)})
	}
	return nil
}

func (st *walkState) refuse(c Candidate, code string) {
	st.diag(code, c.Path, "")
	st.res.Files = append(st.res.Files, File{Candidate: c, Refused: code})
}

// readErr maps a read error: permission_denied continues the walk; an absent
// file is no candidate when it was looked up by name (user scope), but a
// listed candidate removed during the walk fails the unit, like anything
// else.
func (w *Walker) readErr(st *walkState, p string, c Candidate, err error) error {
	switch {
	case errors.Is(err, fs.ErrPermission):
		st.refuse(c, DiagPermissionDenied)
		return nil
	case errors.Is(err, fs.ErrNotExist) && !st.listed:
		return nil
	}
	return &entryError{"read candidate", p, err}
}
