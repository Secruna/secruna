// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"
)

// Pattern is one row of the candidate-pattern table (scan-engine §2.2).
type Pattern struct {
	// Path is the unit-relative path, / separated. The repository walk (§2.5)
	// reads it as a doublestar glob; ListCandidates takes fixed paths only.
	Path string
	// Client is the agent client the file belongs to.
	Client string
	// Scope is the finding scope of a file found by this row.
	Scope FindingScope
	// Format names the parser that reads the file.
	Format string
	// AlsoReadBy names the other clients that execute the file (§2.3 D-2).
	AlsoReadBy []string
	// NameOnly, TrackedOnly, MaxBytes and Select are those of the Row.
	NameOnly, TrackedOnly bool
	MaxBytes              int64
	Select                string
}

// Patterns returns the candidate-pattern table as data. It holds one
// row: <repo>/.mcp.json (scan-engine §2.2.1).
func Patterns() []Pattern {
	return []Pattern{
		{Path: ".mcp.json", Client: "claude-code", Scope: FindingProject, Format: "json"},
	}
}

// LinkTarget classifies the target of a symbolic-link candidate
// (scan-engine §2.5 step 9). It never carries the target path.
type LinkTarget string

// The link target classes. Only LinkInside may be read.
const (
	LinkInside    LinkTarget = "inside_root"
	LinkOutside   LinkTarget = "outside_root"
	LinkAbsolute  LinkTarget = "absolute"
	LinkDangling  LinkTarget = "dangling"
	LinkDirectory LinkTarget = "directory"
)

// Candidate is a file that matched a candidate pattern. Nothing has been read
// from it yet.
type Candidate struct {
	// Path is unit-relative with / separators.
	Path string
	// Pattern is the table row that matched.
	Pattern Pattern
	// Size is the size of the file, or of the link target when LinkTarget
	// is LinkInside; 0 otherwise.
	Size int64
	// Mode is the lstat mode of the entry.
	Mode fs.FileMode
	// Symlink reports that the entry is a symbolic link.
	Symlink bool
	// LinkTarget classifies the link target; empty when Symlink is false.
	LinkTarget LinkTarget
}

// ListCandidates returns the candidates of u in table order, limited to the
// files under u.Path. Every lookup goes through an os.Root at the unit root,
// so no candidate escapes it; symbolic links are classified, not followed
// out of the root. Entries that are neither regular files nor symbolic links
// are not candidates. A link that is replaced while it is classified is an
// error.
func ListCandidates(ctx context.Context, u Unit) ([]Candidate, error) {
	root, err := os.OpenRoot(u.Root)
	if err != nil {
		return nil, fmt.Errorf("discover: open unit root: %w", err)
	}
	defer func() { _ = root.Close() }()

	out := []Candidate{}
	for _, p := range Patterns() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !underPath(p.Path, u.Path) {
			continue
		}
		c, ok, err := candidate(rootFS{root}, p)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, c)
		}
	}
	return out, nil
}

func candidate(fsys linkFS, p Pattern) (Candidate, bool, error) {
	name := p.Path
	if strings.ContainsAny(name, `*?[{\`) {
		return Candidate{}, false, fmt.Errorf("discover: candidate row %s is no fixed path", name)
	}
	fi, err := fsys.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return Candidate{}, false, nil
	}
	if err != nil {
		return Candidate{}, false, fmt.Errorf("discover: lstat candidate: %w", err)
	}
	c := Candidate{Path: p.Path, Pattern: p, Mode: fi.Mode()}
	switch {
	case fi.Mode().IsRegular():
		c.Size = fi.Size()
		return c, true, nil
	case fi.Mode()&fs.ModeSymlink == 0:
		return Candidate{}, false, nil
	}
	// The class is that of the repository walk (symlink.go): a target inside
	// the root that is neither a regular file nor a directory is no
	// candidate, like such an entry itself, and a target that cannot be
	// resolved for another reason than leaving the root is dangling.
	c.Symlink = true
	c.LinkTarget = classify(fsys, name)
	var tfi fs.FileInfo
	var statErr error
	if c.LinkTarget == LinkInside {
		tfi, statErr = fsys.Stat(name)
	}
	// The class and the size come from later lookups than fi. They describe
	// this entry only when the same link is still there after them.
	if after, err := fsys.Lstat(name); err != nil || after.Mode() != fi.Mode() || !os.SameFile(fi, after) {
		return Candidate{}, false, fmt.Errorf("%w: %s", errChanged, name)
	}
	switch c.LinkTarget {
	case "":
		return Candidate{}, false, nil
	case LinkInside:
		if statErr != nil || !tfi.Mode().IsRegular() {
			return Candidate{}, false, fmt.Errorf("%w: %s", errChanged, name)
		}
		c.Size = tfi.Size()
	case LinkOutside, LinkAbsolute, LinkDangling, LinkDirectory:
		// Recorded, never read: Size stays 0.
	}
	return c, true, nil
}

// underPath reports whether the unit-relative file rel lies under the
// unit-relative scan path scope ("" is the whole unit).
func underPath(rel, scope string) bool {
	if scope == "" {
		return true
	}
	return strings.HasPrefix(path.Clean(rel), scope+"/")
}
