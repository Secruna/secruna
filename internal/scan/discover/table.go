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
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/secruna/secruna/internal/platform/paths"
)

// Base is the root a Row's path is relative to (scan-engine §2.2 notation).
type Base string

// The bases of the discovery table.
const (
	// BaseRepo is <repo>, the unit root; such rows are matched by the walk.
	BaseRepo Base = "<repo>"
	// BaseClaude is $CLAUDE, resolved by internal/platform/paths (§2.4).
	BaseClaude Base = "$CLAUDE"
	// BaseClaudeJSON is the .claude.json rule of assumption A-3 (macOS and
	// Linux columns of §2.2.1): with CLAUDE_CONFIG_DIR set,
	// $CLAUDE/.claude.json when it exists, else ~/.claude.json.
	BaseClaudeJSON Base = "claude.json"
	// BaseSystem marks an absolute path of the operating system.
	BaseSystem Base = "system"
	// BaseHome is ~, the home directory (%USERPROFILE% on Windows).
	BaseHome Base = "~"
	// BaseCodex is $CODEX, resolved by internal/platform/paths (§2.4).
	BaseCodex Base = "$CODEX"
	// BaseCursorCLI is $CURSOR_CLI, the directory of cli-config.json. Every
	// existing candidate root of §2.4 is read, the active one first.
	BaseCursorCLI Base = "$CURSOR_CLI"
	// BaseCopilot is $COPILOT (§2.4).
	BaseCopilot Base = "$COPILOT"
	// BaseAppConfig is the directory that holds the VS Code user directory
	// (§2.4): ~/Library/Application Support, $XDG_CONFIG_HOME or ~/.config,
	// %APPDATA%. Claude Desktop and the VS Code variants live there too.
	BaseAppConfig Base = "app_config"
	// BaseZsh is $ZDOTDIR, else ~; BaseFish is $XDG_CONFIG_HOME/fish, else
	// ~/.config/fish (§2.4).
	BaseZsh  Base = "zsh"
	BaseFish Base = "fish"
)

// ReasonUnsupportedInMode is the not_assessed reason of a location that this
// release does not read (scan-engine §2.2.1).
const ReasonUnsupportedInMode = "unsupported_in_mode"

// PerOS holds one value per operating system; "" means the row does not
// apply there. Paths are written with "/"; a Windows path starts with its
// drive ("C:/Program Files/…").
type PerOS struct {
	Darwin, Linux, Windows string
}

// For returns the value for a GOOS value.
func (p PerOS) For(goos string) string {
	switch goos {
	case "darwin":
		return p.Darwin
	case "linux":
		return p.Linux
	case "windows":
		return p.Windows
	}
	return ""
}

func same(p string) PerOS { return PerOS{Darwin: p, Linux: p, Windows: p} }

// Row is one row of the discovery table (scan-engine §2.2) as data.
type Row struct {
	// Client is the agent client the files belong to.
	Client string
	// Scope is the finding scope of a file found by this row.
	Scope FindingScope
	// Base is the root Path is relative to.
	Base Base
	// Path is the doublestar glob per operating system, relative to Base
	// (absolute for BaseSystem).
	Path PerOS
	// MaxDepth bounds the directory levels a "**" segment spans.
	MaxDepth int
	// Format is the file format; Parser the parser of scan-engine §3.1.
	Format, Parser string
	// Nodes are the model node kinds produced from the file (§3.4).
	Nodes []string
	// NotRead is the reason the location is listed but not read; "" when
	// the row is read.
	NotRead string
	// NotAssessed and Detail are the not_assessed record of a row that is
	// not read and is reported as a gap; empty otherwise.
	NotAssessed, Detail string
	// Keys, when set, are the only top-level keys a parser may read from
	// the file; the others are discarded unread.
	Keys []string
	// AlsoReadBy names the other clients that execute the file; it is read
	// once, by this row (scan-engine §2.3 D-2).
	AlsoReadBy []string
	// NameOnly rows are listed by name; their content is never read.
	NameOnly bool
	// TrackedOnly rows are candidates only when git tracks the file; while
	// the git state is unknown they are listed by name and not read.
	TrackedOnly bool
	// MaxBytes lowers the candidate size limit of the walk; 0 keeps it.
	MaxBytes int64
	// Select is a rule applied after the walk: SelectFirstFound or
	// SelectReferenced (table_gha.go); "" for none. Repository rows only.
	Select string
}

// NotAssessedRecord is one not_assessed entry of the user unit.
type NotAssessedRecord struct {
	Reason string `json:"reason"`
	Detail string `json:"detail"`
}

// Table returns the discovery table as data, in table order.
func Table() []Row {
	return withCursorAlsoReadBy(slices.Concat(
		claudeRows(), cursorRows(), codexRows(), copilotRows(), ghaRows(), crossRows(), extraRows(),
	))
}

// RepoPatterns returns the candidate patterns of the read <repo> rows. A
// "**" with a depth bound is expanded into one pattern per depth, so that the
// walk's matcher enforces the bound.
func RepoPatterns(rows []Row) []Pattern {
	out := []Pattern{}
	for _, r := range rows {
		if r.Base != BaseRepo || r.NotRead != "" {
			continue
		}
		for _, g := range expandDepth(r.Path.Linux, r.MaxDepth) {
			out = append(out, Pattern{
				Path: g, Client: r.Client, Scope: r.Scope, Format: r.Format, AlsoReadBy: r.AlsoReadBy,
				NameOnly: r.NameOnly, TrackedOnly: r.TrackedOnly, MaxBytes: r.MaxBytes, Select: r.Select,
			})
		}
	}
	return out
}

func expandDepth(glob string, maxDepth int) []string {
	before, after, ok := strings.Cut(glob, "**/")
	if !ok {
		return []string{glob}
	}
	out := make([]string, 0, maxDepth+1)
	for d := 0; d <= maxDepth; d++ {
		out = append(out, before+strings.Repeat("*/", d)+after)
	}
	return out
}

// UserResult is the outcome of discovering the user unit.
type UserResult struct {
	WalkResult
	// NotAssessedRecords are the rows of this OS that are not read and
	// reported as gaps, in table order.
	NotAssessedRecords []NotAssessedRecord
}

// WalkUser discovers the user, managed and system rows of rows for goos
// with the roots of r. Files are opened by their exact path or through the
// bounded glob of their row; the home directory is never listed. User-scope
// symbolic links to files and directories are followed (scan-engine §2.5, last
// paragraph). A goos other than the one r was resolved for is an error.
func WalkUser(ctx context.Context, r *paths.Resolver, goos string, rows []Row) (UserResult, error) {
	return walkUser(ctx, osFS{}, r, goos, rows)
}

// UserFS is a read-only file system of the absolute paths of the user
// unit, in the separators of the operating system being scanned. Lstat
// reports what a path resolves to, as for the process file system.
type UserFS interface {
	ReadDir(name string, n int) ([]fs.DirEntry, error)
	Lstat(name string) (fs.FileInfo, error)
	Open(name string) (io.ReadCloser, error)
}

// WalkUserFS is WalkUser over an injected file system, so that a user unit
// of another operating system can be discovered on any runner (the paths
// design of internal/platform/paths).
func WalkUserFS(ctx context.Context, fsys UserFS, r *paths.Resolver, goos string, rows []Row) (UserResult, error) {
	if fsys == nil {
		return UserResult{}, errors.New("discover: no user file system")
	}
	return walkUser(ctx, fsys, r, goos, rows)
}

// osFS is the user-scope file system: absolute paths of the discovery table,
// links followed (scan-engine §2.5). Its Lstat therefore reports the link
// target; Walker.candidate reads only what is a regular file both before and
// after the open.
type osFS struct{}

func (osFS) ReadDir(name string, n int) ([]fs.DirEntry, error) {
	d, err := os.Open(filepath.Clean(name))
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	return d.ReadDir(n)
}

// Lstat follows links: user-scope links are read (§2.5).
func (osFS) Lstat(name string) (fs.FileInfo, error) { return os.Stat(name) }

func (osFS) Open(name string) (io.ReadCloser, error) { return os.Open(filepath.Clean(name)) }

type userWalk struct {
	st  *walkState
	w   *Walker
	r   *paths.Resolver
	sep string
	pat Pattern
	// top is the directory in which the wildcards of the current row start.
	top    string
	listed map[string][]fs.DirEntry
}

func walkUser(ctx context.Context, fsys walkFS, r *paths.Resolver, goos string, rows []Row) (UserResult, error) {
	if resolved := resolvedOS(r); goos != resolved {
		return UserResult{}, fmt.Errorf("discover: user walk for %q with the roots of %q", goos, resolved)
	}
	st := &walkState{ctx: ctx, fsys: fsys, res: WalkResult{Files: []File{}, Complete: true}}
	u := &userWalk{st: st, w: &Walker{maxFile: MaxCandidateBytes}, r: r, sep: "/", listed: map[string][]fs.DirEntry{}}
	if goos == "windows" {
		u.sep = `\`
	}
	out := UserResult{NotAssessedRecords: []NotAssessedRecord{}}
	for _, row := range rows {
		p := row.Path.For(goos)
		if row.Base == BaseRepo || p == "" {
			continue
		}
		if row.NotRead != "" {
			if row.NotAssessed != "" {
				out.NotAssessedRecords = append(out.NotAssessedRecords, NotAssessedRecord{Reason: row.NotAssessed, Detail: row.Detail})
			}
			continue
		}
		if row.Select != "" {
			return UserResult{}, fmt.Errorf("discover: row %s/%s: a Select rule applies to repository files only", row.Base, p)
		}
		bases, segs, err := u.start(row.Base, p)
		if err != nil {
			return UserResult{}, err
		}
		u.pat = Pattern{
			Path: string(row.Base) + "/" + p, Client: row.Client, Scope: row.Scope, Format: row.Format,
			AlsoReadBy: row.AlsoReadBy, NameOnly: row.NameOnly, TrackedOnly: row.TrackedOnly, MaxBytes: row.MaxBytes,
		}
		for _, base := range bases {
			u.top = base
			for _, seg := range segs[:max(slices.IndexFunc(segs, isGlob), 0)] {
				u.top = u.join(u.top, seg)
			}
			if err := u.visit(base, segs, row.MaxDepth); err != nil {
				return UserResult{}, err
			}
		}
	}
	out.WalkResult = st.res
	return out, nil
}

// resolvedOS returns the GOOS value r was resolved for: only a Windows home
// does not start with "/", and only macOS has the VS Code user directory under
// Library without a variable that relocates it.
func resolvedOS(r *paths.Resolver) string {
	if !strings.HasPrefix(r.Home(), "/") {
		return "windows"
	}
	for _, root := range r.Roots() {
		if root.Name == paths.RootVSCodeUser && root.Var == "" && strings.HasSuffix(root.Dir, "/Library/Application Support/Code") {
			return "darwin"
		}
	}
	return "linux"
}

// start returns the directories a row's glob starts in, in reading order,
// and its segments.
func (u *userWalk) start(b Base, p string) ([]string, []string, error) {
	segs := strings.Split(p, "/")
	switch b {
	case BaseSystem:
		// "" for "/…", the drive for "C:/…".
		return segs[:1], segs[1:], nil
	case BaseHome:
		return []string{u.r.Home()}, segs, nil
	case BaseCodex, BaseCursorCLI:
		name := paths.RootCodex
		if b == BaseCursorCLI {
			name = paths.RootCursorCLI
		}
		dirs := u.roots(name)
		if len(dirs) == 0 {
			return nil, nil, fmt.Errorf("discover: no %s root resolved", name)
		}
		return dirs, segs, nil
	case BaseClaude, BaseClaudeJSON:
		var claude *paths.Root
		for _, root := range u.r.Roots() {
			if root.Name == paths.RootClaude {
				claude = &root
				break
			}
		}
		if claude == nil {
			return nil, nil, errors.New("discover: no $CLAUDE root resolved")
		}
		if b == BaseClaude {
			return []string{claude.Dir}, segs, nil
		}
		if claude.Var != "" {
			if _, err := u.st.fsys.Lstat(u.join(claude.Dir, p)); err == nil {
				return []string{claude.Dir}, segs, nil
			} else if !errors.Is(err, fs.ErrNotExist) {
				return nil, nil, u.wrap("stat relocated Claude JSON", u.join(claude.Dir, p), err)
			}
		}
		return []string{u.r.Home()}, segs, nil
	case BaseCopilot, BaseZsh, BaseFish, BaseAppConfig:
		name := map[Base]paths.RootName{
			BaseCopilot: paths.RootCopilot, BaseZsh: paths.RootZsh, BaseFish: paths.RootFish, BaseAppConfig: paths.RootVSCodeUser,
		}[b]
		for _, root := range u.r.Roots() {
			if root.Name != name {
				continue
			}
			if b == BaseAppConfig {
				dir, err := appConfigDir(root.Dir)
				if err != nil {
					return nil, nil, err
				}
				return []string{dir}, segs, nil
			}
			return []string{root.Dir}, segs, nil
		}
		return nil, nil, fmt.Errorf("discover: no %s root resolved", name)
	case BaseRepo:
	}
	return nil, nil, fmt.Errorf("discover: row base %q is not a user location", b)
}

// appConfigDir is the directory that holds the VS Code directory vscode
// ("" when that is /Code). internal/platform/paths resolves it as
// <application configuration>/Code; any other directory says nothing about
// where the other applications keep their files and is an error.
func appConfigDir(vscode string) (string, error) {
	i := strings.LastIndexAny(vscode, `/\`)
	if i < 0 || vscode[i+1:] != "Code" {
		return "", errors.New("discover: the VS Code directory is not named Code, so the application configuration directory is unknown")
	}
	return vscode[:i], nil
}

// roots returns the distinct directories of the resolved roots named name,
// in resolution order (the active root first).
func (u *userWalk) roots(name paths.RootName) []string {
	var out []string
	for _, root := range u.r.Roots() {
		if root.Name == name && !slices.Contains(out, root.Dir) {
			out = append(out, root.Dir)
		}
	}
	return out
}

func (u *userWalk) join(dir, name string) string { return dir + u.sep + name }

// parent returns the directory of p; "" is above the first separator.
func (u *userWalk) parent(p string) string { return p[:max(strings.LastIndex(p, u.sep), 0)] }

func isGlob(seg string) bool { return strings.ContainsAny(seg, `*?[\`) }

// visit matches segs below dir. A "**" spans at most budget directories;
// a literal segment is never listed, only a wildcard segment's directory.
func (u *userWalk) visit(dir string, segs []string, budget int) error {
	if err := u.st.ctx.Err(); err != nil {
		return err
	}
	seg, rest := segs[0], segs[1:]
	if seg == "**" {
		if err := u.visit(dir, rest, budget); err != nil || budget <= 0 {
			return err
		}
		ents, err := u.list(dir)
		if err != nil {
			return err
		}
		for _, e := range ents {
			if p := u.join(dir, e.Name()); u.isDir(p, e, true) {
				if err := u.visit(p, segs, budget-1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if !isGlob(seg) {
		p := u.join(dir, seg)
		if len(rest) == 0 {
			return u.file(p)
		}
		return u.visit(p, rest, budget)
	}
	ents, err := u.list(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if ok, _ := path.Match(seg, e.Name()); !ok {
			continue
		}
		p := u.join(dir, e.Name())
		switch {
		case len(rest) == 0 && !e.IsDir():
			err = u.file(p)
		case len(rest) > 0 && u.isDir(p, e, slices.ContainsFunc(rest, isGlob)):
			err = u.visit(p, rest, budget)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// isDir reports whether the glob continues below the entry e at p. A link to
// a directory is followed (scan-engine §2.5), except, when directories below it
// would be listed, a link to a directory that holds the link or the home
// directory: that is a loop, or it would list the home directory. A loop within
// the directory of the glob hides no file; any other skipped link is recorded.
func (u *userWalk) isDir(p string, e fs.DirEntry, lists bool) bool {
	if e.Type()&fs.ModeSymlink == 0 {
		return e.IsDir()
	}
	fi, err := u.st.fsys.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false
	case errors.Is(err, fs.ErrPermission):
		u.denied(p)
		return false
	case err != nil:
		u.diag(DiagSymlinkOutsideRoot, p, string(LinkDangling))
		return false
	case !fi.IsDir() || !lists:
		return fi.IsDir()
	}
	for _, d := range []string{u.parent(p), u.r.Home()} {
		for {
			// The separator makes the first component the root directory.
			if dfi, err := u.st.fsys.Lstat(d + u.sep); err == nil && os.SameFile(dfi, fi) {
				if !strings.HasPrefix(d, u.top) {
					u.diag(DiagSymlinkDirSkipped, p, "")
				}
				return false
			}
			if d == "" {
				break
			}
			d = u.parent(d)
		}
	}
	return true
}

// diag records a diagnostic at the logical path of p, once although several
// rows may pass p.
func (u *userWalk) diag(code, p, detail string) {
	if d := (WalkDiagnostic{Code: code, Path: u.r.Logical(p), Detail: detail}); !slices.Contains(u.st.res.Diagnostics, d) {
		u.st.diag(d.Code, d.Path, d.Detail)
	}
}

// denied records that the rows below p are not read: never a complete result.
func (u *userWalk) denied(p string) {
	u.diag(DiagPermissionDenied, p, "")
	u.st.res.Complete = false
	u.st.res.IncompleteReason = DiagPermissionDenied
	u.st.res.NotAssessed = NotAssessedTreeTruncated
}

// list reads a directory once per run, in byte order of names. A missing
// directory is empty; a denied one is a diagnostic.
func (u *userWalk) list(dir string) ([]fs.DirEntry, error) {
	if ents, ok := u.listed[dir]; ok {
		return ents, nil
	}
	remaining := MaxWalkEntries - u.st.entries
	ents, err := u.st.fsys.ReadDir(dir, remaining+1)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		ents = nil
	case errors.Is(err, fs.ErrPermission):
		u.denied(dir)
		ents = nil
	case err != nil && !errors.Is(err, io.EOF):
		return nil, u.wrap("read user directory", dir, err)
	case len(ents) > remaining:
		u.st.limit(u.r.Logical(dir), "entries")
		ents = nil
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	u.st.entries += len(ents)
	u.listed[dir] = ents
	return ents, nil
}

// wrap names p by its logical path (scan-engine §5.3) and drops the
// absolute path of a *fs.PathError, keeping the cause for errors.Is.
func (u *userWalk) wrap(what, p string, err error) error {
	if ctxErr := u.st.ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
		return err
	}
	var causes []error
	if errors.Is(err, errChanged) {
		causes = append(causes, errChanged)
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		causes = append(causes, pe.Err)
	}
	if len(causes) == 0 {
		causes = append(causes, err)
	}
	return fmt.Errorf("discover: %s %s: %w", what, u.r.Logical(p), errors.Join(causes...))
}

// file reads one candidate with the limits of the walk and reports it at its
// logical path (scan-engine §5.3).
func (u *userWalk) file(p string) error {
	files, diags := len(u.st.res.Files), len(u.st.res.Diagnostics)
	if err := u.w.candidate(u.st, p, u.pat); err != nil {
		// The walker's own text names the absolute path; its cause is kept.
		if cause := errors.Unwrap(err); cause != nil {
			err = cause
		}
		return u.wrap("read user file", p, err)
	}
	logical := u.r.Logical(p)
	for i := files; i < len(u.st.res.Files); i++ {
		u.st.res.Files[i].Path = logical
		u.st.res.FilesExamined++
	}
	for i := diags; i < len(u.st.res.Diagnostics); i++ {
		u.st.res.Diagnostics[i].Path = logical
	}
	return nil
}
