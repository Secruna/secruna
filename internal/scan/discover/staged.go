// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is the git object-name format, not a security primitive.
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/secruna/secruna/internal/scan/discover/gitindex"
)

// The diagnostic codes of --staged (scan-engine §2.8, §3.3). Each is per
// file: a loose object that is malformed or does not hash to its name is
// parse_error (class error: the input could not be assessed), one that
// cannot be opened or read is permission_denied. Neither is the unit-level
// git_index_unreadable, because the index itself was read.
const (
	DiagStagedObjectPacked  = "staged_object_packed"
	DiagStagedObjectCorrupt = "parse_error"
)

// maxLooseHeader bounds the header "blob <decimal length>\0" of a loose
// object: a 20-digit length, the type and the NUL fit.
const maxLooseHeader = 32

var (
	errLooseCorrupt  = errors.New("discover: loose object malformed")
	errLooseTooLarge = errors.New("discover: loose object larger than the limit")
)

// Staged applies --staged to the walk of u (scan-engine §2.8 steps 1 to
// 3): only candidates in the index stay, and each read candidate gets the
// staged content: the working-tree content when its blob id equals the index
// object id, else the loose object. An object that is not loose is refused
// with staged_object_packed, so its rules are not assessed (input_unparsed).
// When the index was not read, every candidate is listed unread (the git
// state is unknown). Name-only candidates are kept as they are.
func (w *Walker) Staged(ctx context.Context, u Unit, ix gitindex.Index, res WalkResult) WalkResult {
	out := res
	out.Files = []File{}
	objects := objectsDir(u.GitDir)
	for _, f := range res.Files {
		switch {
		case ix.State != gitindex.StateRead:
			out.Files = append(out.Files, File{Candidate: f.Candidate, Unread: true, NotAssessed: ReasonGitStateUnknown})
			continue
		case ctx.Err() != nil:
			out.Files = append(out.Files, File{Candidate: f.Candidate, Unread: true})
			continue
		case ix.Tracked(f.Path) != gitindex.TrackedTrue:
			continue
		case f.Pattern.NameOnly:
			out.Files = append(out.Files, f)
			continue
		}
		out.Files = append(out.Files, w.stagedFile(objects, ix, f))
	}
	out.Diagnostics = stagedDiagnostics(res, out.Files)
	return out
}

// stagedDiagnostics replaces the per-file diagnostics of the walk by those
// of the staged files, in walk order. A refusal that still holds keeps its
// diagnostic with the detail; diagnostics of no candidate stay.
func stagedDiagnostics(walked WalkResult, staged []File) []WalkDiagnostic {
	type key struct{ code, path string }
	before, after := map[key]bool{}, map[key]bool{}
	for _, f := range walked.Files {
		before[key{f.Refused, f.Path}] = true
	}
	for _, f := range staged {
		after[key{f.Refused, f.Path}] = true
	}
	var out []WalkDiagnostic
	for _, d := range walked.Diagnostics {
		if k := (key{d.Code, d.Path}); !before[k] || after[k] {
			out = append(out, d)
		}
	}
	for _, f := range staged {
		if f.Refused != "" && !before[key{f.Refused, f.Path}] {
			out = append(out, WalkDiagnostic{Code: f.Refused, Path: f.Path})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return walkBefore(out[i].Path, out[j].Path) })
	return out
}

// stagedFile returns f with its staged content, or refused or unread.
func (w *Walker) stagedFile(objects string, ix gitindex.Index, f File) File {
	if f.Symlink && f.Refused != "" {
		return f // refused either way; the walk says why
	}
	i, ok := slices.BinarySearchFunc(ix.Entries, f.Path, func(e gitindex.Entry, p string) int { return strings.Compare(e.Path, p) })
	if !ok || ix.Entries[i].Mode&0o170000 != 0o100000 || f.Symlink {
		// Below a sparse directory (no blob id), or not a regular file
		// in the index: the staged content is not known.
		return File{Candidate: f.Candidate, Unread: true}
	}
	oid := ix.Entries[i].ObjectID
	if f.Content != nil && (blobID(ix.Format, f.Content) == oid || blobID(ix.Format, append([]byte(bom), f.Content...)) == oid) {
		// Equal to the staged content, or to it without its byte-order
		// mark, which the walk removed anyway.
		return f
	}
	limit := w.maxFile
	if f.Pattern.MaxBytes > 0 && f.Pattern.MaxBytes < limit {
		limit = f.Pattern.MaxBytes
	}
	c := f.Candidate
	data, err := readLoose(objects, ix.Format, oid, limit)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return File{Candidate: c, Refused: DiagStagedObjectPacked}
	case errors.Is(err, errLooseTooLarge):
		return File{Candidate: c, Refused: DiagFileTooLarge}
	case errors.Is(err, errLooseCorrupt):
		return File{Candidate: c, Refused: DiagStagedObjectCorrupt}
	case err != nil:
		return File{Candidate: c, Refused: DiagPermissionDenied}
	}
	c.Size = int64(len(data))
	switch {
	case bytes.IndexByte(data[:min(len(data), BinarySniffBytes)], 0) >= 0:
		return File{Candidate: c, Refused: DiagBinaryFile}
	case !utf8.Valid(data):
		return File{Candidate: c, Refused: DiagInvalidUTF8}
	}
	return File{Candidate: c, Content: bytes.TrimPrefix(data, []byte(bom))}
}

// objectsDir is <git-dir>/objects, or that of the common directory of a
// linked work tree. An unreadable commondir leaves the git directory, whose
// objects are then missing: packed, never content.
func objectsDir(gitDir string) string {
	if data, err := readLimited(filepath.Join(gitDir, "commondir"), maxGitFileBytes); err == nil {
		if dir, err := existingDir(gitDir, firstLine(data)); err == nil {
			gitDir = dir
		}
	}
	return filepath.Join(gitDir, "objects")
}

// readLoose reads the loose object oid under objects, at most limit content
// bytes. A missing object is fs.ErrNotExist (packed).
func readLoose(objects string, format gitindex.ObjectFormat, oid string, limit int64) ([]byte, error) {
	f, err := os.Open(filepath.Join(objects, oid[:2], oid[2:])) //nolint:gosec // G304: the name is the hex object id of the index under the unit's git directory.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return looseObject(f, format, oid, limit)
}

// maxLooseCompressed is the largest zlib stream read for a loose object of at
// most limit content bytes. The format itself has no such bound, because a
// stream may hold any number of empty blocks, so it is what an encoder needs
// at worst, following zlib's deflateBound: 9 bits per byte in the fixed
// Huffman code (n/8), 10 bits per block for its header and end (n/256 and
// n/512), 7 bytes of rounding and stored-block header, and 6 bytes of zlib
// header and checksum.
func maxLooseCompressed(limit int64) int64 {
	n := maxLooseHeader + limit
	return n + n/8 + n/256 + n/512 + 7 + 6
}

// looseObject inflates a loose object and returns its blob content. At most
// maxLooseCompressed(limit) bytes of r are read.
func looseObject(r io.Reader, format gitindex.ObjectFormat, oid string, limit int64) ([]byte, error) {
	zr, err := zlib.NewReader(io.LimitReader(r, maxLooseCompressed(limit)))
	if err != nil {
		return nil, errLooseCorrupt
	}
	defer func() { _ = zr.Close() }()
	return looseContent(zr, format, oid, limit)
}

// looseContent reads an inflated loose object: the header "blob <len>\0",
// exactly len content bytes, then the end of the stream (which makes zlib
// verify its checksum); the content must hash to oid. At most
// maxLooseHeader+limit+1 bytes are read, whatever the stream says.
func looseContent(r io.Reader, format gitindex.ObjectFormat, oid string, limit int64) ([]byte, error) {
	lr := io.LimitReader(r, maxLooseHeader+limit+1)
	var hdr []byte
	for one := make([]byte, 1); ; {
		if _, err := io.ReadFull(lr, one); err != nil || len(hdr) == maxLooseHeader-1 {
			return nil, errLooseCorrupt
		}
		if one[0] == 0 {
			break
		}
		hdr = append(hdr, one[0])
	}
	digits, ok := strings.CutPrefix(string(hdr), "blob ")
	if !ok || digits == "" || (digits[0] == '0' && digits != "0") || strings.Trim(digits, "0123456789") != "" {
		return nil, errLooseCorrupt
	}
	size, err := strconv.ParseInt(digits, 10, 64)
	switch {
	case err != nil || size > limit:
		return nil, errLooseTooLarge
	}
	content := make([]byte, size)
	if _, err := io.ReadFull(lr, content); err != nil {
		return nil, errLooseCorrupt
	}
	if _, err := io.ReadFull(lr, make([]byte, 1)); !errors.Is(err, io.EOF) {
		return nil, errLooseCorrupt
	}
	if blobID(format, content) != oid {
		return nil, errLooseCorrupt
	}
	return content, nil
}

// blobID is the git object name of a blob: the hash of "blob <len>\0" and
// the content.
func blobID(format gitindex.ObjectFormat, content []byte) string {
	var h hash.Hash
	if format == gitindex.SHA256 {
		h = sha256.New()
	} else {
		h = sha1.New() //nolint:gosec // G401: git object names are SHA-1 in SHA-1 repositories.
	}
	_, _ = h.Write([]byte("blob " + strconv.Itoa(len(content)) + "\x00"))
	_, _ = h.Write(content)
	return hex.EncodeToString(h.Sum(nil))
}
