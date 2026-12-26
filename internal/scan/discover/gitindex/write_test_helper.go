// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package gitindex

// This file is the fixture helper of scan-engine §13.1 rule 2: it turns a
// tree.git-index.yaml into a real binary index, so that the index reader is
// exercised by every rule fixture without running git. It is not a _test.go
// file because the rule test runner of another package reuses it; the scanner
// never calls it.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// maxSpecBytes bounds a tree.git-index.yaml.
const maxSpecBytes = 1 << 20

// Spec is the content of a fixture's tree.git-index.yaml (scan-engine
// §13.1 rule 2). The zero ObjectFormat is SHA-1 and the zero Version is 2.
type Spec struct {
	// Tracked lists the tracked paths, relative to the unit root with /.
	Tracked []string
	// ObjectFormat is object_format: sha1 or sha256.
	ObjectFormat ObjectFormat
	// Version is version: 2, 3 or 4.
	Version uint32
	// SparseDirs lists sparse_dirs: directories written as sparse-index
	// directory entries (version 3 or 4 only).
	SparseDirs []string
}

// Files are the git-directory files synthesised from a Spec: write Index to
// <git-dir>/index and Config to <git-dir>/config.
type Files struct {
	Index  []byte
	Config []byte
}

// ParseSpec parses the YAML subset that tree.git-index.yaml uses: top-level
// scalar keys version and object_format, and the lists tracked and
// sparse_dirs (block items "- x" or a flow list "[a, b]"). Comment lines and
// plain, single- or double-quoted scalars are accepted; anything else,
// including a comment after a value, an escape or a repeated key, is an error.
func ParseSpec(data []byte) (Spec, error) {
	if len(data) > maxSpecBytes {
		return Spec{}, errors.New("gitindex: tree.git-index.yaml larger than 1 MiB")
	}
	var spec Spec
	var list *[]string
	seen := map[string]bool{}
	for n, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimRight(raw, " \t\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if item, ok := strings.CutPrefix(trimmed, "- "); ok && line != trimmed {
			path, ok := scalar(strings.TrimSpace(item))
			if list == nil || !ok {
				return Spec{}, fmt.Errorf("gitindex: tree.git-index.yaml line %d: unexpected list item", n+1)
			}
			*list = append(*list, path)
			continue
		}
		key, value, ok := strings.Cut(trimmed, ":")
		if !ok || line != trimmed {
			return Spec{}, fmt.Errorf("gitindex: tree.git-index.yaml line %d: want key: value", n+1)
		}
		if seen[key] {
			return Spec{}, fmt.Errorf("gitindex: tree.git-index.yaml line %d: repeated key", n+1)
		}
		seen[key] = true
		value = strings.TrimSpace(value)
		list = nil
		switch key {
		case "tracked", "sparse_dirs":
			target := &spec.Tracked
			if key == "sparse_dirs" {
				target = &spec.SparseDirs
			}
			switch {
			case value == "":
				list = target
			case strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]"):
				items := strings.TrimSpace(value[1 : len(value)-1])
				if items == "" {
					continue
				}
				for item := range strings.SplitSeq(items, ",") {
					path, ok := scalar(strings.TrimSpace(item))
					if !ok {
						return Spec{}, fmt.Errorf("gitindex: tree.git-index.yaml line %d: unexpected list item", n+1)
					}
					*target = append(*target, path)
				}
			default:
				return Spec{}, fmt.Errorf("gitindex: tree.git-index.yaml line %d: %s must be a list", n+1, key)
			}
		case "object_format":
			format, ok := scalar(value)
			if !ok {
				return Spec{}, fmt.Errorf("gitindex: tree.git-index.yaml line %d: object_format must be a scalar", n+1)
			}
			spec.ObjectFormat = ObjectFormat(format)
		case "version":
			text, _ := scalar(value) // "" is not a number either
			v, err := strconv.ParseUint(text, 10, 32)
			if err != nil {
				return Spec{}, fmt.Errorf("gitindex: tree.git-index.yaml line %d: version: %w", n+1, err)
			}
			spec.Version = uint32(v)
		default:
			return Spec{}, fmt.Errorf("gitindex: tree.git-index.yaml line %d: unknown key", n+1)
		}
	}
	if _, err := spec.normalised(); err != nil {
		return Spec{}, err
	}
	return spec, nil
}

// scalar returns the value of a non-empty plain or quoted YAML scalar, and
// false for syntax that ParseSpec does not read.
func scalar(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	if s[0] == '"' || s[0] == '\'' {
		if len(s) < 3 || s[len(s)-1] != s[0] {
			return "", false
		}
		s = s[1 : len(s)-1]
		return s, !strings.ContainsAny(s, "\"'\\")
	}
	return s, !strings.ContainsAny(s[:1], "[]{}&*!|>%@#`") && !strings.Contains(s, " #")
}

// normalised fills the defaults and validates the spec.
func (s Spec) normalised() (Spec, error) {
	if s.ObjectFormat == "" {
		s.ObjectFormat = SHA1
	}
	if s.Version == 0 {
		s.Version = 2
	}
	switch {
	case s.ObjectFormat != SHA1 && s.ObjectFormat != SHA256:
		return Spec{}, errors.New("gitindex: object_format must be sha1 or sha256")
	case s.Version < 2 || s.Version > 4:
		return Spec{}, errors.New("gitindex: version must be 2, 3 or 4")
	case len(s.SparseDirs) > 0 && s.Version < 3:
		return Spec{}, errors.New("gitindex: sparse_dirs need version 3 or 4")
	}
	seen := map[string]bool{}
	for i, p := range slices.Concat(s.Tracked, s.SparseDirs) {
		if i >= len(s.Tracked) {
			p = strings.TrimSuffix(p, "/")
		}
		if !validPath(p) || strings.ContainsRune(p, 0) || seen[p] {
			return Spec{}, errors.New("gitindex: paths must be unique, relative and without empty, . or .. components")
		}
		seen[p] = true
	}
	return s, nil
}

// Synthesize writes the binary index and the config of a Spec.
func Synthesize(spec Spec) (Files, error) {
	s, err := spec.normalised()
	if err != nil {
		return Files{}, err
	}
	entries := make([]synthEntry, 0, len(s.Tracked)+len(s.SparseDirs))
	for _, p := range s.Tracked {
		entries = append(entries, synthEntry{path: p})
	}
	var exts [][]byte
	for _, d := range s.SparseDirs {
		entries = append(entries, synthEntry{path: strings.TrimSuffix(d, "/") + "/", dir: true, skipWorktree: true})
	}
	if len(s.SparseDirs) > 0 {
		exts = append(exts, extension("sdir", nil))
	}
	slices.SortFunc(entries, func(a, b synthEntry) int { return strings.Compare(a.path, b.path) })
	config := "[core]\n\trepositoryformatversion = 0\n"
	if s.ObjectFormat == SHA256 {
		config = "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectformat = sha256\n"
	}
	return Files{Index: encode(s.Version, s.ObjectFormat, entries, exts), Config: []byte(config)}, nil
}

// synthEntry is one entry to encode; entries are written in the given order.
type synthEntry struct {
	path         string
	stage        int
	dir          bool
	intentToAdd  bool
	skipWorktree bool
}

// encode writes an index of the given version and object format, with
// deterministic stat fields (all zero) and the checksum.
func encode(version uint32, format ObjectFormat, entries []synthEntry, exts [][]byte) []byte {
	var b bytes.Buffer
	b.WriteString("DIRC")
	_ = binary.Write(&b, binary.BigEndian, version)
	_ = binary.Write(&b, binary.BigEndian, uint32(len(entries))) //nolint:gosec // G115: fixture sizes are small.
	prev := ""
	for _, e := range entries {
		start := b.Len()
		b.Write(make([]byte, 24)) // ctime, mtime, dev, ino
		mode := uint32(0o100644)
		if e.dir {
			mode = 0o040000
		}
		_ = binary.Write(&b, binary.BigEndian, mode)
		b.Write(make([]byte, 12)) // uid, gid, size
		oid, _ := hex.DecodeString(syntheticOID(format, e.path))
		b.Write(oid)
		flags := uint16(min(len(e.path), flagNameMask)) | uint16(e.stage&3)<<12
		var ext uint16
		if e.skipWorktree {
			ext |= 0x4000
		}
		if e.intentToAdd {
			ext |= 0x2000
		}
		if ext != 0 {
			flags |= flagExtended
		}
		_ = binary.Write(&b, binary.BigEndian, flags)
		if ext != 0 {
			_ = binary.Write(&b, binary.BigEndian, ext)
		}
		if version == 4 {
			common := 0
			for common < len(prev) && common < len(e.path) && prev[common] == e.path[common] {
				common++
			}
			b.Write(appendVarint(nil, uint64(len(prev)-common))) //nolint:gosec // G115: non-negative.
			b.WriteString(e.path[common:])
			b.WriteByte(0)
		} else {
			b.WriteString(e.path)
			size := (b.Len() - start + 8) &^ 7
			b.Write(make([]byte, start+size-b.Len()))
		}
		prev = e.path
	}
	for _, x := range exts {
		b.Write(x)
	}
	b.Write(format.sum(b.Bytes()))
	return b.Bytes()
}

// appendVarint encodes git's offset varint (the inverse of decoder.varint).
func appendVarint(dst []byte, v uint64) []byte {
	var buf [16]byte
	pos := len(buf) - 1
	buf[pos] = byte(v & 0x7f)
	for v >>= 7; v != 0; v >>= 7 {
		v--
		pos--
		buf[pos] = 0x80 | byte(v&0x7f)
	}
	return append(dst, buf[pos:]...)
}

// extension returns an index extension record: signature, size, data.
func extension(sig string, data []byte) []byte {
	out := append([]byte(sig), 0, 0, 0, 0)
	binary.BigEndian.PutUint32(out[4:], uint32(len(data))) //nolint:gosec // G115: fixture sizes are small.
	return append(out, data...)
}

// syntheticOID is the deterministic object name the helper writes for a path.
func syntheticOID(format ObjectFormat, path string) string {
	return hex.EncodeToString(format.sum([]byte(path)))
}
