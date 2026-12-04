// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package kit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sort"
	"strings"
)

// Exit codes shared by every check. CI
// treats every non-zero code as a failure.
const (
	ExitClean     = 0
	ExitViolation = 1
	ExitCannotRun = 2
	ExitInternal  = 3
)

// ErrNoFiles is returned when git lists no file at all. A check that looks at
// nothing has not run, so the caller must fail.
var ErrNoFiles = errors.New("git listed no files")

// Printer writes lines and remembers the first write error, so that a check
// can report through an io.Writer without ignoring errors.
type Printer struct {
	w   io.Writer
	err error
}

// NewPrinter returns a Printer that writes to w.
func NewPrinter(w io.Writer) *Printer {
	return &Printer{w: w}
}

// Printf formats and writes one message. After the first error it does nothing.
func (p *Printer) Printf(format string, args ...any) {
	if p.err != nil {
		return
	}

	_, p.err = fmt.Fprintf(p.w, format, args...)
}

// Err returns the first write error, or nil.
func (p *Printer) Err() error {
	return p.err
}

// Files returns, sorted, the paths (relative to root, with forward slashes) of
// every file that git tracks plus every untracked file that is not ignored.
func Files(ctx context.Context, root string) ([]string, error) {
	out, err := git(ctx, root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	if err != nil {
		return nil, err
	}

	files := SplitNUL(out)
	if len(files) == 0 {
		return nil, ErrNoFiles
	}

	return files, nil
}

// HasCommits reports whether the repository at root has at least one commit.
func HasCommits(ctx context.Context, root string) bool {
	_, err := git(ctx, root, "rev-parse", "--verify", "--quiet", "HEAD")

	return err == nil
}

// History returns the author and committer names and e-mail addresses and the
// full message of every commit reachable from HEAD, as one text.
func History(ctx context.Context, root string) (string, error) {
	return Log(ctx, root, "%an%n%ae%n%cn%n%ce%n%B")
}

// Log returns "git log" over every commit reachable from HEAD in the given
// pretty format.
func Log(ctx context.Context, root, format string) (string, error) {
	out, err := git(ctx, root, "log", "--format="+format)
	if err != nil {
		return "", err
	}

	return string(out), nil
}

// SplitNUL splits NUL-separated git output into a sorted list without
// duplicates and without empty entries.
func SplitNUL(out []byte) []string {
	seen := make(map[string]struct{})

	for _, part := range bytes.Split(out, []byte{0}) {
		if len(part) == 0 {
			continue
		}

		seen[string(part)] = struct{}{}
	}

	files := make([]string, 0, len(seen))
	for name := range seen {
		files = append(files, name)
	}

	sort.Strings(files)

	return files
}

func git(ctx context.Context, root string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", root}, args...)...)

	var stderr bytes.Buffer

	cmd.Stderr = &stderr

	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}

	return out, nil
}
