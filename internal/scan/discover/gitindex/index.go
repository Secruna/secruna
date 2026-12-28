// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package gitindex

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is the git index checksum and object-name format, not a security primitive.
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// Limits of scan-engine §2.7 and NFR-1.3.
const (
	// MaxIndexBytes is the largest index file read; a larger one is
	// git_index_unsupported (step 3).
	MaxIndexBytes = 64 << 20
	// maxPathBytes bounds one path; maxTotalPathBytes bounds the expanded
	// paths of a version 4 index, whose prefix compression could otherwise
	// grow quadratically. The paths of versions 2 and 3 are part of the file,
	// so version 4 gets no more than the largest file either.
	maxPathBytes      = 32 << 10
	maxTotalPathBytes = MaxIndexBytes
	maxGitFileBytes   = 4096
	maxConfigBytes    = 1 << 20
	headerBytes       = 12
	// ctxEvery is how many entries are parsed between context checks.
	ctxEvery = 4096
)

// Entry flag bits of the index format [git-index].
const (
	flagExtended     = 0x4000
	flagSkipWorktree = 0x4000 // in the extended flags
	flagStageMask    = 0x3000
	flagNameMask     = 0x0fff
	modeTypeMask     = 0o170000
	modeTypeDir      = 0o040000
	fixedEntryFields = 40 // ctime, mtime, dev, ino, mode, uid, gid, size
)

// ObjectFormat is the hash of the repository's object names
// (extensions.objectformat).
type ObjectFormat string

// The object formats of extensions.objectformat.
const (
	SHA1   ObjectFormat = "sha1"
	SHA256 ObjectFormat = "sha256"
)

// size is the length of an object name in bytes.
func (f ObjectFormat) size() int {
	if f == SHA256 {
		return sha256.Size
	}
	return sha1.Size
}

func (f ObjectFormat) sum(data []byte) []byte {
	if f == SHA256 {
		s := sha256.Sum256(data)
		return s[:]
	}
	s := sha1.Sum(data) //nolint:gosec // G401: the git index checksum is SHA-1 in SHA-1 repositories.
	return s[:]
}

// minEntrySize is the smallest on-disk entry: the fixed fields, the object
// name, the flags and a one-byte path (scan-engine §2.7 step 4).
func minEntrySize(f ObjectFormat) int { return fixedEntryFields + f.size() + 2 + 1 }

// State is the units[].git_index value (scan-engine §2.7 step 7).
type State string

// The states of units[].git_index.
const (
	StateRead       State = "read"
	StateAbsent     State = "absent"
	StateUnreadable State = "unreadable"
)

// Code is a diagnostic code of scan-engine §3.3. Both are of class
// warning and make git_tracked null for the unit.
type Code string

// The diagnostics of this package.
const (
	CodeUnsupported Code = "git_index_unsupported"
	CodeUnreadable  Code = "git_index_unreadable"
)

// Tracked is the git_tracked value of a file: true, false or null.
type Tracked uint8

// The three values of git_tracked. The zero value is Unknown, so an Index
// that was never read fails closed.
const (
	TrackedUnknown Tracked = iota
	TrackedTrue
	TrackedFalse
)

// String returns "true", "false" or "null", as in the result JSON.
func (t Tracked) String() string {
	switch t {
	case TrackedTrue:
		return "true"
	case TrackedFalse:
		return "false"
	case TrackedUnknown:
	}
	return "null"
}

// Entry is one tracked path (scan-engine §2.7 step 6).
type Entry struct {
	// Path is relative to the work-tree root with / separators, exact bytes.
	Path string
	// ObjectID is the lower-case hex object name.
	ObjectID string
	// Mode is the git file mode, for example 0o100644.
	Mode uint32
}

// Index is the result of reading a unit's index. Unless State is read,
// Entries is nil and every path is Unknown.
type Index struct {
	State State
	// Code is set when State is unreadable.
	Code Code
	// Reason is a fixed English phrase; it never quotes the input.
	Reason  string
	Format  ObjectFormat
	Version uint32
	// Entries is sorted by Path (byte order), one entry per path.
	Entries []Entry
	// SparseDirs are the sparse-index directory entries, each ending in /,
	// sorted; every path below one is tracked (§2.7 step 5).
	SparseDirs []string
}

// Tracked reports git_tracked for a unit-relative path with / separators.
func (ix Index) Tracked(path string) Tracked {
	if ix.State != StateRead {
		return TrackedUnknown
	}
	if _, ok := slices.BinarySearchFunc(ix.Entries, path, func(e Entry, p string) int {
		return strings.Compare(e.Path, p)
	}); ok || ix.underSparseDir(path) {
		return TrackedTrue
	}
	return TrackedFalse
}

func failed(code Code, reason string) Index {
	return Index{State: StateUnreadable, Code: code, Reason: reason}
}

// Load reads the index of the work tree at root (scan-engine §2.7 steps 1
// to 4): it locates the git directory (root/.git, or the gitdir: line of a
// .git file), reads the object format from the config (of the common
// directory for a linked work tree) and parses <git-dir>/index. git is never
// executed and nothing is written.
func Load(ctx context.Context, root string) Index {
	return LoadFile(ctx, root, "")
}

// LoadFile reads an explicitly selected index with the same checks as Load.
// An empty indexPath selects <git-dir>/index. A relative indexPath is relative
// to the process working directory. Object format and split-index shared files
// still come from root's git directory, never from the index file's directory.
// An unavailable explicit index is unreadable; it never falls back to the default.
func LoadFile(ctx context.Context, root, indexPath string) Index {
	if err := ctx.Err(); err != nil {
		return failed(CodeUnreadable, "cancelled")
	}
	gitDir, found, err := locateGitDir(root)
	switch {
	case err != nil:
		return failed(CodeUnreadable, "git directory cannot be located")
	case !found:
		return Index{State: StateAbsent}
	}
	format, err := readObjectFormat(gitDir)
	switch {
	case errors.Is(err, errUnknownFormat):
		return failed(CodeUnsupported, "object format not sha1 or sha256")
	case err != nil:
		return failed(CodeUnreadable, "git config cannot be read")
	}
	explicit := indexPath != ""
	if !explicit {
		indexPath = filepath.Join(gitDir, "index")
	}
	data, err := readLimited(indexPath, MaxIndexBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist) && !explicit:
		return Index{State: StateAbsent, Format: format}
	case errors.Is(err, errTooLarge):
		return failed(CodeUnsupported, "index larger than 64 MiB")
	case err != nil:
		return failed(CodeUnreadable, "index is not a readable regular file")
	}
	return parse(ctx, data, format, func(name string) ([]byte, error) {
		return readLimited(filepath.Join(gitDir, name), MaxIndexBytes)
	})
}

// locateGitDir returns root/.git if it is a directory, or the directory
// named by the gitdir: line of a .git file (relative to root, or absolute).
func locateGitDir(root string) (string, bool, error) {
	dotGit := filepath.Join(root, ".git")
	fi, err := os.Lstat(dotGit)
	if err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		// Keep dangling links unreadable rather than treating them as absent.
		fi, err = os.Stat(dotGit)
		if err != nil {
			return "", false, err
		}
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", false, nil
	case err != nil:
		return "", false, err
	case fi.IsDir():
		return dotGit, true, nil
	case !fi.Mode().IsRegular():
		return "", false, errors.New("gitindex: .git is neither a directory nor a regular file")
	}
	data, err := readLimited(dotGit, maxGitFileBytes)
	if err != nil {
		return "", false, err
	}
	target, ok := strings.CutPrefix(firstLine(data), "gitdir:")
	if !ok {
		return "", false, errors.New("gitindex: .git file has no gitdir: line")
	}
	dir, err := existingDir(root, strings.TrimSpace(target))
	return dir, err == nil, err
}

// readObjectFormat reads extensions.objectformat from the config of the git
// directory, or of its common directory for a linked work tree. A missing
// config means SHA-1; a wrong guess fails the checksum, or the entry checks if
// git skipped the checksum, and so fails closed.
func readObjectFormat(gitDir string) (ObjectFormat, error) {
	configDir := gitDir
	data, err := readLimited(filepath.Join(gitDir, "commondir"), maxGitFileBytes)
	switch {
	case err == nil:
		if configDir, err = existingDir(gitDir, firstLine(data)); err != nil {
			return "", err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return "", err
	}
	data, err = readLimited(filepath.Join(configDir, "config"), maxConfigBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return SHA1, nil
	case err != nil:
		return "", err
	}
	format, ok := objectFormat(data)
	if !ok {
		return "", errUnknownFormat
	}
	return format, nil
}

// objectFormat scans a git config for extensions.objectformat. Section and
// key names are case-insensitive; the last value wins, as in git. Includes
// are not followed: git does not follow them for the repository format either.
func objectFormat(config []byte) (ObjectFormat, bool) {
	format, section := SHA1, ""
	for raw := range strings.Lines(string(config)) {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "[") {
			end := strings.IndexByte(line, ']')
			if end < 0 {
				continue
			}
			section = strings.ToLower(strings.TrimSpace(line[1:end]))
			line = strings.TrimSpace(line[end+1:])
		}
		if section != "extensions" || line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "objectformat") {
			continue
		}
		if i := strings.IndexAny(value, "#;"); i >= 0 {
			value = value[:i]
		}
		switch strings.ToLower(strings.Trim(strings.TrimSpace(value), `"`)) {
		case "sha1":
			format = SHA1
		case "sha256":
			format = SHA256
		default:
			return "", false
		}
	}
	return format, true
}

// Parse parses the bytes of an index file (scan-engine §2.7 steps 3 to
// 6). It never reports absent. A split index needs its shared index from the
// git directory, which Parse does not have: Load reads it, and Parse reports
// git_index_unreadable unless the link names no shared index.
func Parse(ctx context.Context, data []byte, format ObjectFormat) Index {
	return parse(ctx, data, format, nil)
}

// sharedReader reads the named file of the git directory (a shared index).
type sharedReader func(name string) ([]byte, error)

// parse decodes an index, merges a split index with its shared index and
// separates the sparse directory entries.
func parse(ctx context.Context, data []byte, format ObjectFormat, shared sharedReader) Index {
	raw, bad := decode(ctx, data, format)
	if bad.State != "" {
		return bad
	}
	entries := raw.entries
	if raw.link != nil {
		var err error
		if entries, err = applyLink(ctx, raw, format, shared); err != nil {
			return failed(CodeUnreadable, err.Error())
		}
	}
	// Checked after the merge: an empty name is valid only for a replacement
	// entry of a split index.
	if slices.ContainsFunc(entries, func(e Entry) bool { return !validEntryPath(e) }) {
		return failed(CodeUnreadable, errMalformed.Error())
	}
	entries, dirs := splitSparse(entries)
	// Sorted by path, one entry per path (the lowest stage, which git
	// writes first).
	slices.SortStableFunc(entries, func(a, b Entry) int { return strings.Compare(a.Path, b.Path) })
	entries = slices.CompactFunc(entries, func(a, b Entry) bool { return a.Path == b.Path })
	return Index{State: StateRead, Format: format, Version: raw.version, Entries: slices.Clip(entries), SparseDirs: dirs}
}

// validEntryPath reports whether git could have written the path of e. A sparse
// directory entry ends in /.
func validEntryPath(e Entry) bool {
	if e.Mode&modeTypeMask == modeTypeDir {
		return validPath(strings.TrimSuffix(e.Path, "/"))
	}
	return validPath(e.Path)
}

// validPath reports whether p is relative and has no empty, "." or ".."
// component; git refuses to add any other path.
func validPath(p string) bool {
	for part := range strings.SplitSeq(p, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// rawIndex is a decoded index file: its entries in file order (names may be
// empty, sparse directories included) and the data of a link extension.
type rawIndex struct {
	version uint32
	entries []Entry
	link    []byte
}

// decode checks the header and checksum and decodes the entries and
// extensions. A failure is returned as a non-zero Index.
func decode(ctx context.Context, data []byte, format ObjectFormat) (rawIndex, Index) {
	if len(data) > MaxIndexBytes {
		return rawIndex{}, failed(CodeUnsupported, "index larger than 64 MiB")
	}
	hashLen := format.size()
	if len(data) < headerBytes+hashLen || string(data[:4]) != "DIRC" {
		return rawIndex{}, failed(CodeUnreadable, "no index signature")
	}
	version := binary.BigEndian.Uint32(data[4:8])
	if version < 2 || version > 4 {
		return rawIndex{}, failed(CodeUnsupported, "index version not 2, 3 or 4")
	}
	body := data[:len(data)-hashLen]
	// An all-zero checksum means that git did not compute one
	// (index.skipHash=true); git accepts it too.
	if sum := data[len(body):]; !allZero(sum) && !bytes.Equal(format.sum(body), sum) {
		return rawIndex{}, failed(CodeUnreadable, "index checksum mismatch")
	}
	count := binary.BigEndian.Uint32(data[8:12])
	// Each entry takes at least minEntrySize bytes, so a larger claim is
	// refused before anything is allocated (a 2^31-entry header).
	if int64(count) > int64(len(body)-headerBytes)/int64(minEntrySize(format)) {
		return rawIndex{}, failed(CodeUnreadable, "entry count exceeds the index size")
	}
	p := decoder{data: body, off: headerBytes, version: version, hashLen: hashLen}
	raw := rawIndex{version: version, entries: make([]Entry, 0, count)}
	for i := range count {
		if i%ctxEvery == 0 && ctx.Err() != nil {
			return rawIndex{}, failed(CodeUnreadable, "cancelled")
		}
		e, err := p.entry()
		if err != nil {
			return rawIndex{}, failed(CodeUnreadable, err.Error())
		}
		raw.entries = append(raw.entries, e)
	}
	link, err := p.extensions()
	switch {
	case errors.Is(err, errRequiredExtension):
		return rawIndex{}, failed(CodeUnsupported, err.Error())
	case err != nil:
		return rawIndex{}, failed(CodeUnreadable, err.Error())
	}
	raw.link = link
	return raw, Index{}
}

var (
	errTruncated = errors.New("index truncated")
	errMalformed = errors.New("index entry malformed")
	errTooLarge  = errors.New("gitindex: file too large")
	// errRequiredExtension is an unknown extension that is not optional.
	errRequiredExtension = errors.New("index needs an extension that is not supported")
	// errNotRegular is a git file that is a FIFO, device or directory.
	errNotRegular = errors.New("gitindex: not a regular file")
	// errUnknownFormat is an extensions.objectformat other than sha1 or sha256.
	errUnknownFormat = errors.New("gitindex: unknown extensions.objectformat")
)

type decoder struct {
	data       []byte
	off        int
	version    uint32
	hashLen    int
	prev       string
	totalPaths int
}

func (p *decoder) take(n int) ([]byte, error) {
	if n < 0 || n > len(p.data)-p.off {
		return nil, errTruncated
	}
	b := p.data[p.off : p.off+n]
	p.off += n
	return b, nil
}

// entry parses one cache entry (scan-engine §2.7 step 4).
func (p *decoder) entry() (Entry, error) {
	start := p.off
	fixed, err := p.take(fixedEntryFields + p.hashLen + 2)
	if err != nil {
		return Entry{}, err
	}
	mode := binary.BigEndian.Uint32(fixed[24:28])
	var oidHex [2 * sha256.Size]byte // on the stack: one allocation per object name, not two
	oid := string(oidHex[:hex.Encode(oidHex[:], fixed[fixedEntryFields:fixedEntryFields+p.hashLen])])
	flags := binary.BigEndian.Uint16(fixed[len(fixed)-2:])
	skipWorktree := false
	if flags&flagExtended != 0 {
		if p.version < 3 {
			return Entry{}, errMalformed
		}
		// Extended flags: intent-to-add entries are tracked; skip-worktree
		// marks a sparse directory entry below.
		ext, err := p.take(2)
		if err != nil {
			return Entry{}, err
		}
		skipWorktree = binary.BigEndian.Uint16(ext)&flagSkipWorktree != 0
	}
	nameLen := int(flags & flagNameMask)

	var path string
	if p.version == 4 {
		strip, err := p.varint()
		if err != nil || strip > len(p.prev) {
			return Entry{}, errMalformed
		}
		suffix, err := p.cstring()
		if err != nil {
			return Entry{}, err
		}
		keep := len(p.prev) - strip
		if keep+len(suffix) > maxPathBytes {
			return Entry{}, errMalformed
		}
		path = p.prev[:keep] + string(suffix)
	} else {
		name, err := p.cstring()
		if err != nil {
			return Entry{}, err
		}
		path = string(name)
		// The entry is NUL-padded to a multiple of 8 bytes: 1 to 8 NULs
		// after the name, one of which cstring consumed.
		size := (p.off - 1 - start + 8) &^ 7
		pad, err := p.take(start + size - p.off)
		if err != nil {
			return Entry{}, err
		}
		if bytes.ContainsFunc(pad, func(r rune) bool { return r != 0 }) {
			return Entry{}, errMalformed
		}
	}
	if len(path) > maxPathBytes || nameLen != min(len(path), flagNameMask) {
		return Entry{}, errMalformed
	}
	if mode&modeTypeMask == modeTypeDir && !sparseDir(path, skipWorktree) {
		return Entry{}, errMalformed
	}
	p.totalPaths += len(path)
	if p.totalPaths > maxTotalPathBytes {
		return Entry{}, errMalformed
	}
	p.prev = path
	return Entry{Path: path, ObjectID: oid, Mode: mode}, nil
}

// cstring returns the bytes up to the next NUL and consumes the NUL.
func (p *decoder) cstring() ([]byte, error) {
	rest := p.data[p.off:]
	if len(rest) > maxPathBytes+1 {
		rest = rest[:maxPathBytes+1]
	}
	n := bytes.IndexByte(rest, 0)
	if n < 0 {
		return nil, errMalformed
	}
	b := p.data[p.off : p.off+n]
	p.off += n + 1
	return b, nil
}

// varint decodes git's offset varint of the version 4 path compression.
// A value above maxPathBytes can never be a valid strip length and is
// refused before it can overflow.
func (p *decoder) varint() (int, error) {
	val := 0
	for i := 0; ; i++ {
		b, err := p.take(1)
		if err != nil || val > maxPathBytes {
			return 0, errMalformed
		}
		if i > 0 {
			val++
		}
		val = val<<7 | int(b[0]&0x7f)
		if b[0]&0x80 == 0 {
			return val, nil
		}
	}
}

// extensions walks the extensions between the entries and the checksum.
// It returns the data of a split index's link extension (nil without one).
// sdir only announces sparse directory entries and is skipped, as is every
// optional extension (signature starting with A to Z); any other extension is
// errRequiredExtension.
func (p *decoder) extensions() ([]byte, error) {
	var link []byte
	for p.off < len(p.data) {
		hdr, err := p.take(8)
		if err != nil {
			return nil, err
		}
		data, err := p.take(int(binary.BigEndian.Uint32(hdr[4:8])))
		if err != nil {
			return nil, err
		}
		switch sig := string(hdr[:4]); {
		case sig == "link":
			if link != nil {
				return nil, errMalformed
			}
			link = data
		case sig != "sdir" && (sig[0] < 'A' || sig[0] > 'Z'):
			return nil, errRequiredExtension
		}
	}
	return link, nil
}

func allZero(b []byte) bool {
	return !slices.ContainsFunc(b, func(c byte) bool { return c != 0 })
}

func existingDir(base, p string) (string, error) {
	if p == "" {
		return "", errors.New("gitindex: empty path")
	}
	if !filepath.IsAbs(p) {
		// Not filepath.Join: it drops ".." by name, but the parent of a
		// symbolic link's target is not the parent of the link.
		p = base + string(filepath.Separator) + p
	}
	p, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(p)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", errors.New("gitindex: not a directory")
	}
	return p, nil
}

// readLimited reads at most limit bytes; a larger file is errTooLarge. Only a
// regular file (after links) is opened; anything else is errNotRegular.
func readLimited(path string, limit int64) ([]byte, error) {
	fi, err := os.Stat(path)
	switch {
	case err != nil:
		return nil, err
	case !fi.Mode().IsRegular():
		return nil, errNotRegular
	case fi.Size() > limit:
		return nil, errTooLarge
	}
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	// Sized for the file, so that reading a large index leaves no outgrown
	// buffers behind. The limit holds for a file that has grown since.
	buf := bytes.NewBuffer(make([]byte, 0, fi.Size()+bytes.MinRead))
	if _, err = buf.ReadFrom(io.LimitReader(f, limit+1)); err != nil {
		return nil, err
	}
	if int64(buf.Len()) > limit {
		return nil, errTooLarge
	}
	return buf.Bytes(), nil
}

// openRegular opens path for reading and refuses anything but a regular file.
// It checks the opened file, because the path can be replaced after a check by
// name, and it does not wait for the writer of a named pipe.
func openRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|nonblockFlag(runtime.GOOS), 0) //nolint:gosec // G304: a git file of the scanned work tree or the index the user selected.
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = errNotRegular
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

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

func firstLine(data []byte) string {
	line, _, _ := bytes.Cut(data, []byte("\n"))
	return strings.TrimSpace(strings.TrimSuffix(string(line), "\r"))
}
