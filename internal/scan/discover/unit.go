// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

// Scope is the --scope value of FR-1.2 (scan-engine §2.1).
type Scope string

// The scopes of scan-engine §2.1.
const (
	ScopeRepo Scope = "repo"
	ScopeUser Scope = "user"
	ScopeAll  Scope = "all"
)

// ParseScope accepts exactly repo, user or all; anything else is an error.
func ParseScope(s string) (Scope, error) {
	switch sc := Scope(s); sc {
	case ScopeRepo, ScopeUser, ScopeAll:
		return sc, nil
	}
	return "", errors.New("discover: unknown scope, want repo, user or all")
}

// FindingScope is the scope a finding's file belongs to (scan-engine §2.1).
type FindingScope string

// The finding scopes of scan-engine §2.1.
const (
	FindingProject FindingScope = "project"
	FindingLocal   FindingScope = "local"
	FindingUser    FindingScope = "user"
	FindingManaged FindingScope = "managed"
)

// MaxAncestorLevels bounds the upward search for the unit root: the start
// directory and at most this many ancestors are examined (scan-engine §2.1).
const MaxAncestorLevels = 32

// Read limits for the small git files this package parses.
const (
	maxGitFileBytes   = 4096
	maxGitConfigBytes = 1 << 20
)

// ErrNoUnit is returned when no work-tree root is found within
// MaxAncestorLevels on the start directory's device.
var ErrNoUnit = errors.New("discover: not inside a git work tree")

// Unit is one repository unit (scan-engine §2.1).
type Unit struct {
	// ID is the normalised origin remote, or local/<basename of Root>.
	ID string
	// Root is the absolute work-tree root, symbolic links resolved.
	Root string
	// GitDir is the absolute git directory (Root/.git, or the target of a
	// gitdir: line).
	GitDir string
	// Path is the scanned PATH relative to Root, with / separators; empty
	// when PATH is the root. Only files under it are read.
	Path string
}

// Rel returns abs relative to the unit root with / separators. A path that
// is not under the root is an error.
func (u Unit) Rel(abs string) (string, error) {
	rel, err := filepath.Rel(u.Root, abs)
	if err != nil || !filepath.IsLocal(rel) {
		return "", errors.New("discover: path is outside the unit root")
	}
	if rel == "." {
		return "", nil
	}
	return filepath.ToSlash(rel), nil
}

// Resolve finds the unit that path belongs to: the nearest ancestor of path
// (path included) that holds .git, searching upward at most
// MaxAncestorLevels and never across a device boundary. git is never run.
func Resolve(ctx context.Context, path string) (Unit, error) {
	return resolve(ctx, path, deviceOf)
}

// deviceFunc returns a comparable device identifier of a directory, or false
// when the platform does not expose one.
type deviceFunc func(path string, fi fs.FileInfo) (any, bool)

func resolve(ctx context.Context, path string, device deviceFunc) (Unit, error) {
	if err := ctx.Err(); err != nil {
		return Unit{}, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return Unit{}, fmt.Errorf("discover: absolute path: %w", err)
	}
	start, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return Unit{}, fmt.Errorf("discover: resolve PATH: %w", err)
	}
	fi, err := os.Stat(start)
	if err != nil {
		return Unit{}, fmt.Errorf("discover: stat PATH: %w", err)
	}
	if !fi.IsDir() {
		return Unit{}, errors.New("discover: PATH is not a directory")
	}
	startDev, devKnown := device(start, fi)

	dir := start
	for level := 0; ; level++ {
		if err := ctx.Err(); err != nil {
			return Unit{}, err
		}
		gitDir, found, err := findGitDir(dir)
		if err != nil {
			return Unit{}, err
		}
		if found {
			return newUnit(dir, gitDir, start)
		}
		parent := filepath.Dir(dir)
		if level == MaxAncestorLevels || parent == dir || !devKnown {
			return Unit{}, ErrNoUnit
		}
		pfi, err := os.Stat(parent)
		if err != nil {
			return Unit{}, ErrNoUnit
		}
		if d, ok := device(parent, pfi); !ok || d != startDev {
			return Unit{}, ErrNoUnit
		}
		dir = parent
	}
}

func newUnit(root, gitDir, start string) (Unit, error) {
	u := Unit{Root: root, GitDir: gitDir}
	rel, err := u.Rel(start)
	if err != nil {
		return Unit{}, err
	}
	u.Path = rel
	id, err := unitID(root, gitDir)
	if err != nil {
		return Unit{}, err
	}
	u.ID = id
	return u, nil
}

// findGitDir reports whether dir holds .git and returns the git directory.
// A .git file must carry a gitdir: line naming an existing directory;
// otherwise it is an error (fail closed).
func findGitDir(dir string) (string, bool, error) {
	dotGit := filepath.Join(dir, ".git")
	fi, err := os.Lstat(dotGit)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", false, nil
	case err != nil:
		return "", false, fmt.Errorf("discover: lstat .git: %w", err)
	case fi.IsDir():
		return dotGit, true, nil
	case !fi.Mode().IsRegular():
		return "", false, errors.New("discover: .git is neither a directory nor a regular file")
	}
	data, err := readLimited(dotGit, maxGitFileBytes)
	if err != nil {
		return "", false, err
	}
	target, ok := strings.CutPrefix(firstLine(data), "gitdir:")
	if !ok || strings.TrimSpace(target) == "" {
		return "", false, errors.New("discover: .git file has no gitdir: line")
	}
	gitDir, err := existingDir(dir, strings.TrimSpace(target))
	if err != nil {
		return "", false, fmt.Errorf("discover: gitdir of .git file: %w", err)
	}
	return gitDir, true, nil
}

// unitID returns the normalised origin, or local/<basename> when there is no
// usable origin. The config of a linked work tree is in its common directory.
func unitID(root, gitDir string) (string, error) {
	local := localID(root)
	configDir := gitDir
	data, err := readLimited(filepath.Join(gitDir, "commondir"), maxGitFileBytes)
	switch {
	case err == nil:
		if configDir, err = existingDir(gitDir, firstLine(data)); err != nil {
			return "", fmt.Errorf("discover: commondir: %w", err)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return "", err
	}
	data, err = readLimited(filepath.Join(configDir, "config"), maxGitConfigBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return local, nil
	}
	if err != nil {
		return "", err
	}
	if id, ok := normaliseRemote(originURL(data)); ok {
		return id, nil
	}
	return local, nil
}

// localID is local/<basename of root> with every rune that safe refuses, and
// every separator, replaced by _; a root without a usable basename (the file
// system root) gives local/_.
func localID(root string) string {
	base := strings.Map(func(r rune) rune {
		if r == '/' || !safe(string(r)) {
			return '_'
		}
		return r
	}, filepath.Base(root))
	if base == "" || base == "." || base == ".." {
		base = "_"
	}
	return "local/" + base
}

func existingDir(base, p string) (string, error) {
	if p == "" {
		return "", errors.New("empty path")
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(base, p)
	}
	p = filepath.Clean(p)
	dir, err := openGitDirectory(p)
	if err != nil {
		return "", err
	}
	_ = dir.Close()
	return p, nil
}

// openGitDirectory opens an absolute directory path component by component,
// refusing symbolic links and directory replacements. Explicit gitdir and
// commondir paths may be outside the unit for linked work trees.
func openGitDirectory(path string) (*os.Root, error) {
	anchor := filepath.VolumeName(path) + string(filepath.Separator)
	rel, err := filepath.Rel(anchor, path)
	if err != nil || !filepath.IsLocal(rel) {
		return nil, errors.New("discover: git directory path is not absolute")
	}
	dir, err := os.OpenRoot(anchor)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "." {
			continue
		}
		before, err := dir.Lstat(part)
		if err != nil {
			_ = dir.Close()
			return nil, err
		}
		if !before.IsDir() {
			_ = dir.Close()
			return nil, errors.New("discover: git directory component is not a directory")
		}
		next, err := dir.OpenRoot(part)
		_ = dir.Close()
		if err != nil {
			return nil, err
		}
		after, err := next.Stat(".")
		if err != nil || !os.SameFile(before, after) {
			_ = next.Close()
			return nil, errors.New("discover: git directory changed while it was opened")
		}
		dir = next
	}
	return dir, nil
}

// readLimited reads a regular file of at most limit bytes; a larger file is
// an error, never truncated silently. Directory components and the file must
// not be symbolic links (FR-1.20). The open is confined to the checked parent
// directory; the file must be regular and match the pre-open identity before
// any bytes are read. A concurrent replacement by a FIFO can still block in
// Open; preventing that requires a platform non-blocking open helper.
func readLimited(path string, limit int64) ([]byte, error) {
	dir, err := openGitDirectory(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	name := filepath.Base(path)
	before, err := dir.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("discover: %s is not a regular file", filepath.Base(path))
	}
	f, err := dir.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	after, err := f.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, fmt.Errorf("discover: %s changed while it was opened", filepath.Base(path))
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("discover: read %s: %w", filepath.Base(path), err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("discover: %s exceeds %d bytes", filepath.Base(path), limit)
	}
	return data, nil
}

func firstLine(data []byte) string {
	line, _, _ := bytes.Cut(data, []byte("\n"))
	return strings.TrimSpace(string(line))
}

// originURL returns the first url of [remote "origin"] in a git config, or
// "" when there is none. Section and key names are case-insensitive, the
// subsection name is case-sensitive (git-config(1)). include directives are
// not followed.
func originURL(data []byte) string {
	in := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), maxGitConfigBytes)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			in = isOriginHeader(line)
			continue
		}
		if !in {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if ok && strings.EqualFold(strings.TrimSpace(key), "url") {
			return configValue(value)
		}
	}
	return ""
}

func isOriginHeader(line string) bool {
	end := strings.IndexByte(line, ']')
	if end < 0 {
		return false
	}
	header := strings.TrimSpace(line[1:end])
	if name, sub, ok := strings.Cut(header, " "); ok {
		return strings.EqualFold(name, "remote") && strings.TrimSpace(sub) == `"origin"`
	}
	// Deprecated form [remote.origin]: the subsection is lower-cased by git.
	return strings.EqualFold(header, "remote.origin")
}

// configValue strips an inline comment and surrounding double quotes.
func configValue(v string) string {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, `"`) {
		if end := strings.IndexByte(v[1:], '"'); end >= 0 {
			return v[1 : end+1]
		}
		return ""
	}
	if i := strings.IndexAny(v, "#;"); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

// normaliseRemote applies scan-engine §2.1 to a remote URL: scheme, user
// information, port and the .git suffix removed, host lower-cased, scp form
// host:owner/repo rewritten to host/owner/repo. A remote without a host (a
// local path or file:// URL) or with an unsafe path yields false, so that the
// unit id never contains an absolute path or credentials.
func normaliseRemote(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	var authority, path string
	if scheme, rest, ok := strings.Cut(s, "://"); ok {
		if strings.EqualFold(scheme, "file") {
			return "", false
		}
		authority, path, ok = strings.Cut(rest, "/")
		if !ok {
			return "", false
		}
		authority = stripPort(authority[strings.LastIndexByte(authority, '@')+1:])
	} else {
		var found bool
		authority, path, found = strings.Cut(s, ":")
		// A single ASCII letter before the colon is a drive letter (C:/x,
		// C:x), a local path like git's has_dos_drive_prefix, not a host.
		if !found || strings.ContainsAny(authority, `/\`) || isDriveLetter(authority) {
			return "", false
		}
		authority = authority[strings.LastIndexByte(authority, '@')+1:]
	}
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	path = strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	host := strings.ToLower(authority)
	segments := strings.FieldsFunc(path, func(r rune) bool { return r == '/' })
	if len(segments) == 0 {
		return "", false
	}
	for _, seg := range append([]string{host}, segments...) {
		if seg == "" || seg == "." || seg == ".." || !safe(seg) {
			return "", false
		}
	}
	return host + "/" + strings.Join(segments, "/"), true
}

func isDriveLetter(s string) bool {
	return len(s) == 1 && ('a' <= s[0] && s[0] <= 'z' || 'A' <= s[0] && s[0] <= 'Z')
}

func stripPort(hostport string) string {
	if strings.HasPrefix(hostport, "[") {
		if end := strings.IndexByte(hostport, ']'); end >= 0 {
			return hostport[:end+1]
		}
		return ""
	}
	host, _, _ := strings.Cut(hostport, ":")
	return host
}

// safe refuses whitespace, control characters, backslashes and @ (left-over
// user information) in an id component.
func safe(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool {
		return r <= ' ' || r == 0x7f || r == '\\' || r == '@'
	})
}

// deviceOf returns the Dev field of the platform's stat structure. It uses
// reflection so that this file compiles on every platform without build
// tags. Where no Dev field exists (Windows) the volume name of the path
// (C:, \\server\share) is the device; without either the device is unknown.
func deviceOf(path string, fi fs.FileInfo) (any, bool) {
	if dev, ok := sysDevice(fi.Sys()); ok {
		return dev, true
	}
	if vol := filepath.VolumeName(path); vol != "" {
		return "volume:" + strings.ToLower(vol), true
	}
	return nil, false
}

func sysDevice(sys any) (any, bool) {
	v := reflect.ValueOf(sys)
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return nil, false
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return nil, false
	}
	dev := v.FieldByName("Dev")
	if !dev.IsValid() || !dev.CanInterface() {
		return nil, false
	}
	return dev.Interface(), true
}
