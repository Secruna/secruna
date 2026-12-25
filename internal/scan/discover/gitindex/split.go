// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package gitindex

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/bits"
	"slices"
)

// The failures of a split index (scan-engine §2.7 step 5). Each is
// git_index_unreadable; none quotes the input.
var (
	errLink            = errors.New("split index link extension malformed")
	errSharedMissing   = errors.New("shared index cannot be read")
	errSharedMismatch  = errors.New("shared index checksum does not match the link")
	errSharedMalformed = errors.New("shared index malformed")
)

// applyLink merges a split index with the shared index its link extension
// names ([git-index] "Split index"; git's merge_base_index): the shared
// entries in file order, less those of the delete bitmap, with the entries
// of the replace bitmap replaced in bit order by the first entries of the
// split index (written with an empty name), then the remaining entries of
// the split index added. A link with the null hash names no shared index.
func applyLink(ctx context.Context, split rawIndex, format ObjectFormat, shared sharedReader) ([]Entry, error) {
	hashLen := format.size()
	if len(split.link) < hashLen {
		return nil, errLink
	}
	hash, rest := split.link[:hashLen], split.link[hashLen:]
	if !slices.ContainsFunc(hash, func(b byte) bool { return b != 0 }) {
		return split.entries, nil
	}
	if shared == nil {
		return nil, errSharedMissing
	}
	data, err := shared("sharedindex." + hex.EncodeToString(hash))
	if err != nil {
		return nil, errSharedMissing
	}
	if len(data) < hashLen || !bytes.Equal(data[len(data)-hashLen:], hash) {
		return nil, errSharedMismatch
	}
	base, bad := decode(ctx, data, format)
	if bad.State != "" || base.link != nil {
		return nil, errSharedMalformed
	}
	n := len(base.entries)
	del, replace := make([]bool, n), make([]bool, n)
	if len(rest) > 0 {
		var used, usedReplace int
		if del, used, err = readEWAH(rest, n); err != nil {
			return nil, err
		}
		if replace, usedReplace, err = readEWAH(rest[used:], n); err != nil {
			return nil, err
		}
		if used+usedReplace != len(rest) {
			return nil, errLink // garbage after the bitmaps
		}
	}
	return merge(base.entries, split.entries, del, replace)
}

// merge applies the bitmaps. A replaced entry keeps its shared path;
// an entry marked both deleted and replaced makes the link malformed, and so
// does a replaced sparse directory: git never writes a split index with one,
// and a file entry in its place would make the paths below it untracked.
func merge(base, split []Entry, del, replace []bool) ([]Entry, error) {
	out := make([]Entry, 0, len(base)+len(split))
	next := 0
	for i, e := range base {
		switch {
		case del[i] && replace[i]:
			return nil, errLink
		case replace[i]:
			if next >= len(split) || split[next].Path != "" || e.Mode&modeTypeMask == modeTypeDir {
				return nil, errLink
			}
			e.ObjectID, e.Mode = split[next].ObjectID, split[next].Mode
			next++
		case del[i]:
			continue
		}
		out = append(out, e)
	}
	// An entry the split index adds for a path the shared index also holds
	// is the newer one and replaces the shared entries of that path, as
	// git's add_index_entry does.
	added := make(map[string]bool, len(split)-next)
	for _, e := range split[next:] {
		added[e.Path] = true
	}
	out = slices.DeleteFunc(out, func(e Entry) bool { return added[e.Path] })
	return append(out, split[next:]...), nil
}

// readEWAH decodes one serialised EWAH bitmap (git's ewah_read_mmap) of a
// bitmap over n entries and returns the bits and the bytes used. A set bit
// at or beyond n, and truncated input, are errors.
func readEWAH(data []byte, n int) ([]bool, int, error) {
	if len(data) < 8 {
		return nil, 0, errLink
	}
	words := int(binary.BigEndian.Uint32(data[4:8]))
	size := 8 + 8*words + 4
	if len(data) < size {
		return nil, 0, errLink
	}
	set := make([]bool, n)
	pos := 0 // bit position of the next word
	for i := 0; i < words; {
		rlw := binary.BigEndian.Uint64(data[8+8*i:])
		i++
		run := int((rlw>>1)&0xffffffff) * 64
		if rlw&1 == 1 && run > 0 {
			if pos+run > n {
				return nil, 0, errLink
			}
			for b := pos; b < pos+run; b++ {
				set[b] = true
			}
		}
		pos += run
		for range int(rlw >> 33) {
			if i >= words {
				return nil, 0, errLink
			}
			for w := binary.BigEndian.Uint64(data[8+8*i:]); w != 0; w &= w - 1 {
				b := pos + bits.TrailingZeros64(w)
				if b >= n {
					return nil, 0, errLink
				}
				set[b] = true
			}
			i++
			pos += 64
		}
	}
	return set, size, nil
}
