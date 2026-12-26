// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// allRevisions is the default of -rev: every commit reachable from any ref.
const allRevisions = "--all"

// gitlink is the mode of a submodule entry: a commit elsewhere, not a blob.
const gitlink = "160000"

var errNoCommits = errors.New("no commit to audit")

// git runs git in one repository.
type git struct {
	root string
	env  []string
}

func (g git) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", g.root}, args...)...)
	cmd.Env = auditGitEnv(g.env)
	// Only the new squash commit uses the caller's configured identity.
	if len(args) > 0 && args[0] == "commit" {
		cmd.Env = commitGitEnv(g.env)
	}
	return cmd
}

// auditGitEnv isolates revision traversal from ambient Git overrides.
func auditGitEnv(extra []string) []string {
	var env []string
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "GIT_") {
			env = append(env, value)
		}
	}
	env = append(env, extra...)
	return append(env, "GIT_NO_REPLACE_OBJECTS=1", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
}

// commitGitEnv strips ambient repository overrides while keeping the caller's
// Git identity configuration and author or committer environment variables.
func commitGitEnv(extra []string) []string {
	var env []string
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "GIT_") ||
			strings.HasPrefix(value, "GIT_AUTHOR_") ||
			strings.HasPrefix(value, "GIT_COMMITTER_") {
			env = append(env, value)
		}
	}
	env = append(env, extra...)
	return append(env, "GIT_NO_REPLACE_OBJECTS=1")
}

// line returns the standard output of a git command without the surrounding
// white space. The error names the subcommand and the exit status, never the
// output: it may quote a file.
func (g git) line(ctx context.Context, args ...string) (string, error) {
	out, err := g.command(ctx, args...).Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w", args[0], err)
	}
	return strings.TrimSpace(string(out)), nil
}

// commit is a hash and its metadata: lines 1 to 4 name author and committer, the message starts at line 5.
type commit struct{ hash, meta string }

// entry says that a commit added the blob at the path, or changed the path to it.
type entry struct{ commit, path, blob string }

// ref is a ref and the object it names; tag is the tagger and the message of
// an annotated tag (line 1 the name, line 2 the address, then the message).
type ref struct{ name, object, tag string }

// history is everything the audit reads from git, oldest commit first.
type history struct {
	head                 string
	commits              []commit
	roots, tips          []string // commits without a parent, and commits that are no parent in commits; sorted
	refs                 []ref    // only when every ref is audited
	entries              []entry
	headEntries          []entry
	headPaths, headBlobs map[string]bool
}

func loadHistory(ctx context.Context, g git, rev string) (*history, error) {
	shallow, err := g.line(ctx, "rev-parse", "--is-shallow-repository")
	if err != nil || shallow != "false" {
		return nil, errors.New("history is shallow or unavailable")
	}
	grafts, err := g.line(ctx, "rev-parse", "--path-format=absolute", "--git-path", "info/grafts")
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(filepath.Clean(grafts)); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("grafts exist or cannot be inspected")
	}
	head, err := g.line(ctx, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	if err != nil {
		return nil, fmt.Errorf("%w: HEAD is not a commit", errNoCommits)
	}
	if rev != allRevisions {
		if strings.HasPrefix(rev, "-") {
			return nil, errors.New("-rev is " + allRevisions + " or one revision")
		}
		if _, err := g.line(ctx, "rev-parse", "--verify", "--quiet", rev+"^{commit}"); err != nil {
			return nil, errors.New("-rev does not name a commit")
		}
	}
	h := &history{head: head, headPaths: map[string]bool{}, headBlobs: map[string]bool{}}
	meta, err := g.line(ctx, "log", rev, "--reverse", "-z", "--format=%H %P%n%an%n%ae%n%cn%n%ce%n%B")
	if err != nil {
		return nil, err
	}
	isParent := map[string]bool{}
	for _, record := range strings.Split(meta, "\x00") {
		if ids, rest, ok := strings.Cut(record, "\n"); ok {
			hash, parents, _ := strings.Cut(ids, " ")
			h.commits = append(h.commits, commit{hash: hash, meta: rest})
			if parents == "" {
				h.roots = append(h.roots, hash)
			}
			for _, parent := range strings.Fields(parents) {
				isParent[parent] = true
			}
		}
	}
	for _, c := range h.commits {
		if !isParent[c.hash] {
			h.tips = append(h.tips, c.hash)
		}
	}
	slices.Sort(h.roots)
	slices.Sort(h.tips)
	if len(h.commits) == 0 {
		return nil, errNoCommits
	}
	raw, err := g.line(ctx, "log", rev, "--reverse", "-m", "--root", "--raw", "-z", "--no-abbrev", "--no-renames", "--format=%x01%H")
	if err != nil {
		return nil, err
	}
	if h.entries, err = parseRaw(raw); err != nil {
		return nil, err
	}
	if rev == allRevisions {
		if h.refs, err = loadRefs(ctx, g); err != nil {
			return nil, err
		}
	}
	tree, err := g.line(ctx, "ls-tree", "-r", "-z", "HEAD")
	if err != nil {
		return nil, err
	}
	for _, record := range strings.Split(tree, "\x00") {
		// "<mode> <type> <object>\t<path>"
		if meta, file, ok := strings.Cut(record, "\t"); ok {
			h.headPaths[file] = true
			if strings.HasPrefix(meta, gitlink+" ") {
				continue // a submodule: no blob of this repository
			}
			blob := meta[strings.LastIndex(meta, " ")+1:]
			h.headBlobs[blob] = true
			h.headEntries = append(h.headEntries, entry{commit: head, path: file, blob: blob})
		}
	}
	return h, nil
}

// loadRefs reads every ref as "<object> <type> <name>" NUL "<tag text>" NUL.
// A ref name holds no space, no control character and no NUL.
func loadRefs(ctx context.Context, g git) ([]ref, error) {
	out, err := g.command(ctx, "for-each-ref",
		"--format=%(objectname) %(objecttype) %(refname)%00%(taggername)%0a%(taggeremail)%0a%(contents)%00").Output()
	if err != nil {
		return nil, errors.New("git for-each-ref: the refs cannot be read")
	}
	var refs []ref
	records := strings.Split(string(out), "\x00")
	for i := 0; i+1 < len(records); i += 2 {
		fields := strings.Fields(records[i])
		if len(fields) != 3 || !isHash(fields[0]) {
			return nil, errors.New("git for-each-ref: a record is not a ref")
		}
		r := ref{object: fields[0], name: fields[2]}
		if fields[1] == "tag" {
			r.tag = records[i+1]
		}
		refs = append(refs, r)
	}
	if strings.TrimSpace(records[len(records)-1]) != "" {
		return nil, errors.New("git for-each-ref: a record is incomplete")
	}
	return refs, nil
}

// parseRaw reads "git log --raw -z --format=%x01%H": a record "\x01<hash>"
// per commit, then per changed path a record ":<old mode> <new mode> <old
// blob> <new blob> <status>" followed by the path. Anything else is an error.
func parseRaw(raw string) ([]entry, error) {
	var entries []entry
	current := ""
	records := strings.Split(raw, "\x00")
	for i := 0; i < len(records); i++ {
		record := strings.TrimPrefix(records[i], "\n")
		switch {
		case record == "":
		case strings.HasPrefix(record, "\x01"):
			current = record[1:]
		case strings.HasPrefix(record, ":") && i+1 < len(records) && current != "":
			fields := strings.Fields(record[1:])
			if len(fields) != 5 {
				return nil, errors.New("git log: a change record does not have five fields")
			}
			i++
			if strings.Trim(fields[3], "0") == "" {
				continue // the path was deleted
			}
			e := entry{commit: current, path: records[i], blob: fields[3]}
			if fields[1] == gitlink {
				e.blob = ""
			}
			entries = append(entries, e)
		default:
			return nil, errors.New("git log: a record is neither a commit nor a change")
		}
	}
	return entries, nil
}

// eachBlob calls fn with every blob, in the given order. fn may read less
// than the whole content.
func (g git) eachBlob(ctx context.Context, blobs []string, fn func(blob string, size int64, content io.Reader) error) (err error) {
	if len(blobs) == 0 {
		return nil
	}
	cmd := g.command(ctx, "cat-file", "--batch")
	cmd.Stdin = strings.NewReader(strings.Join(blobs, "\n") + "\n")
	pipe, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		return fmt.Errorf("git cat-file: %w", err)
	}
	defer func() {
		// After an error the rest of the output is dropped, so that git can end.
		_, _ = io.Copy(io.Discard, pipe)
		if waitErr := cmd.Wait(); waitErr != nil && err == nil {
			err = fmt.Errorf("git cat-file: %w", waitErr)
		}
	}()
	reader := bufio.NewReaderSize(pipe, 1<<16)
	for _, blob := range blobs {
		// "<hash> blob <size>"; a missing object is "<hash> missing".
		header, err := reader.ReadString('\n')
		fields := strings.Fields(header)
		if err != nil || len(fields) != 3 || fields[0] != blob || fields[1] != "blob" {
			return fmt.Errorf("git cat-file: object %s is not a readable blob", blob)
		}
		size, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || size < 0 {
			return fmt.Errorf("git cat-file: object %s has no size", blob)
		}
		content := io.LimitReader(reader, size)
		if err := fn(blob, size, content); err != nil {
			return err
		}
		// The unread rest of the content and the line feed that follows it.
		if _, err := io.Copy(io.Discard, io.MultiReader(content, io.LimitReader(reader, 1))); err != nil {
			return fmt.Errorf("git cat-file: %w", err)
		}
	}
	return nil
}

// isBinary is git's own rule: a NUL byte in the first 8000 bytes.
func isBinary(content []byte) bool {
	return bytes.IndexByte(content[:min(len(content), 8000)], 0) >= 0
}
