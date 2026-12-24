// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
)

// Git file modes of an index entry: the type bits and a submodule.
const (
	gitModeType = 0o170000
	gitModeLink = 0o160000
)

// readFunc reads at most limit+1 bytes of a unit-relative file.
type readFunc = func(name string, limit int64) ([]byte, error)

// refusals notes why staged content could not be read, one code per path.
// The model producers read concurrently.
type refusals struct {
	mu    sync.Mutex
	codes map[string]string
}

func (r *refusals) add(name, code string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.codes == nil {
		r.codes = map[string]string{}
	}
	r.codes[name] = code
}

// workingRegular is read for regular files only: a link, a pipe or a device
// in the place of a tracked file holds no working copy of it.
func workingRegular(root *os.Root, read readFunc) readFunc {
	return func(name string, limit int64) ([]byte, error) {
		fi, err := root.Lstat(filepath.FromSlash(name))
		if err != nil {
			return nil, fmt.Errorf("engine: lstat %w", err)
		}
		if !fi.Mode().IsRegular() {
			return nil, errors.New("engine: no regular file")
		}
		return read(name, limit)
	}
}

// stagedFile returns the staged content of name under the verification and
// limits of discovery, or the file refused or unread.
func stagedFile(ctx context.Context, w *discover.Walker, u discover.Unit, idx gitindex.Index, name string, working readFunc) discover.File {
	data, err := working(name, discover.MaxCandidateBytes)
	if err != nil || len(data) > discover.MaxCandidateBytes {
		// nil means "no working bytes": Staged skips the blob-id
		// comparison for nil content (it never hashes nil as the empty
		// blob) and reads the loose object.
		data = nil
	}
	wr := w.Staged(ctx, u, idx, discover.WalkResult{Files: []discover.File{{Path: name, Content: data}}})
	if len(wr.Files) != 1 {
		return discover.File{Path: name, Unread: true}
	}
	return wr.Files[0]
}

// readStaged applies the same object verification and limits as discovery to
// auxiliary scripts, local actions and reusable workflows (§2.8). It never
// falls back to working bytes on a refusal; callers record unparsed input,
// and refused gets the diagnostic code.
func readStaged(ctx context.Context, w *discover.Walker, u discover.Unit, idx gitindex.Index, working readFunc, refused *refusals) readFunc {
	return func(name string, limit int64) ([]byte, error) {
		if !fs.ValidPath(name) || idx.Tracked(name) != gitindex.TrackedTrue || limit <= 0 {
			return nil, errors.New("engine: staged auxiliary file unavailable")
		}
		f := stagedFile(ctx, w, u, idx, name, working)
		if f.Refused != "" {
			refused.add(name, f.Refused)
		}
		if f.Unread || f.Refused != "" || f.Content == nil || int64(len(f.Content)) > limit {
			return nil, errors.New("engine: staged auxiliary file unreadable")
		}
		return f.Content, nil
	}
}

// memName is p as a name of an in-memory tree, which refuses backslashes and
// invalid UTF-8: each such byte becomes a NUL, which no index path holds,
// and its hex code. Distinct paths keep distinct names.
func memName(p string) string {
	if utf8.ValidString(p) && !strings.Contains(p, `\`) {
		return p
	}
	var b strings.Builder
	for i := 0; i < len(p); {
		r, n := utf8.DecodeRuneInString(p[i:])
		if r == '\\' || r == utf8.RuneError && n == 1 {
			fmt.Fprintf(&b, "\x00%02x", p[i])
		} else {
			b.WriteString(p[i : i+n])
		}
		i += n
	}
	return b.String()
}

// stagedWalk is the walk of what a commit would record (§2.8): the candidate
// rules run over the files of the index, each with its staged content, so a
// staged file counts although the working tree lacks it, and CODEOWNERS and
// local actions are selected by staged files. disk, the walk of the working
// tree, adds its directory diagnostics, its limits and the files below
// sparse directories, which the index does not list one by one.
func stagedWalk(ctx context.Context, w *discover.Walker, u discover.Unit, idx gitindex.Index, disk discover.WalkResult, working readFunc) (discover.WalkResult, error) {
	out := w.Staged(ctx, u, idx, disk)
	if idx.State != gitindex.StateRead {
		return out, nil // every candidate is unread
	}

	paths := map[string]string{} // index path by name in the tree
	var tree []discover.MemFile
	for _, e := range idx.Entries {
		if e.Mode&gitModeType == gitModeLink || u.Path != "" && !strings.HasPrefix(e.Path, u.Path+"/") {
			continue
		}
		name := memName(e.Path)
		paths[name] = e.Path
		tree = append(tree, discover.MemFile{Path: name})
	}
	refused, wr, err := walkIndex(ctx, w, tree, func(name string) discover.File {
		return stagedFile(ctx, w, u, idx, paths[name], working)
	})
	if err != nil {
		return discover.WalkResult{}, err
	}

	onDisk := map[string]discover.File{}
	var files []discover.File
	for _, f := range out.Files {
		if _, ok := paths[memName(f.Path)]; ok {
			onDisk[f.Path] = f
		} else {
			files = append(files, f)
		}
	}
	for _, f := range wr.Files {
		if r, ok := refused[f.Path]; ok {
			f.Content, f.Refused, f.Unread = nil, r.Refused, r.Unread
		}
		f.Path = paths[f.Path]
		if d, ok := onDisk[f.Path]; ok && f.Content == nil {
			f.Candidate = d.Candidate // the size, the mode and the link are known
		}
		files = append(files, f)
	}
	slices.SortStableFunc(files, func(a, b discover.File) int {
		return strings.Compare(strings.ReplaceAll(a.Path, "/", "\x00"), strings.ReplaceAll(b.Path, "/", "\x00"))
	})

	diags := slices.DeleteFunc(out.Diagnostics, func(d discover.WalkDiagnostic) bool {
		f, ok := onDisk[d.Path]
		return ok && f.Refused == d.Code
	})
	for _, d := range wr.Diagnostics {
		if r, ok := refused[d.Path]; ok {
			d.Code = r.Refused
		}
		if p, ok := paths[d.Path]; ok {
			d.Path = p
		}
		if d.Code != "" && !slices.Contains(diags, d) {
			diags = append(diags, d)
		}
	}

	out.Files, out.Diagnostics, out.FilesExamined = files, diags, wr.FilesExamined
	if !wr.Complete {
		out.Complete, out.IncompleteReason, out.NotAssessed = false, wr.IncompleteReason, wr.NotAssessed
	}
	return out, nil
}

// walkIndex walks tree twice: once in full to learn the candidates, then the
// candidates alone with what read returns for them, because their content
// selects among them. A file without content is in refused and holds a NUL
// in the tree, which the walk refuses as binary, so that a workflow nobody
// can read keeps every local action selected.
func walkIndex(ctx context.Context, w *discover.Walker, tree []discover.MemFile, read func(string) discover.File) (map[string]discover.File, discover.WalkResult, error) {
	walk := func(files []discover.MemFile) (discover.WalkResult, error) {
		src, err := discover.NewMemSource(files)
		if err != nil {
			return discover.WalkResult{}, fmt.Errorf("%w: staged index holds unusable paths", ErrUsage)
		}
		wr, err := w.WalkSource(ctx, src)
		if err != nil {
			return discover.WalkResult{}, fmt.Errorf("engine: walk index: %w", err)
		}
		return wr, nil
	}
	unknown := []byte{0}
	for i := range tree {
		tree[i].Content = unknown
	}
	all, err := walk(tree)
	if err != nil {
		return nil, discover.WalkResult{}, err
	}
	// Every candidate the walk reads is refused here, also one that is not
	// selected; the files it lists unread are name-only.
	refused := map[string]discover.File{}
	var candidates []discover.MemFile
	for _, f := range all.Files {
		if f.Unread {
			candidates = append(candidates, discover.MemFile{Path: f.Path, Content: unknown})
		}
	}
	var diags []discover.WalkDiagnostic
	for _, d := range all.Diagnostics {
		if d.Code != discover.DiagBinaryFile {
			diags = append(diags, d)
			continue
		}
		c := discover.MemFile{Path: d.Path, Content: unknown}
		if f := read(d.Path); f.Content != nil {
			c.Content = f.Content
		} else {
			refused[d.Path] = f
		}
		candidates = append(candidates, c)
	}
	wr, err := walk(candidates)
	if err != nil {
		return nil, discover.WalkResult{}, err
	}
	all.Files, all.Diagnostics = wr.Files, append(diags, wr.Diagnostics...)
	return refused, all, nil
}
