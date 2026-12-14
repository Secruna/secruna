// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"bytes"
	"encoding/binary"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/event"
)

// controlDecode decodes a wire id as Control does (ee ingest decodeWire, conventions §3): 26 Crockford base-32
// digits of one 128-bit big-endian number, the first digit at most 7.
func controlDecode(t *testing.T, wire string) [16]byte {
	t.Helper()
	var id [16]byte
	if len(wire) != 30 || !strings.HasPrefix(wire, "evt_") || wire[4] > '7' {
		t.Fatalf("Control refuses %q", wire)
	}
	for _, c := range wire[4:] {
		digit := strings.IndexRune("0123456789abcdefghjkmnpqrstvwxyz", c)
		if digit < 0 {
			t.Fatalf("Control refuses %q", wire)
		}
		carry := byte(digit) //nolint:gosec // G115: a digit is 0-31.
		for i := 15; i >= 0; i-- {
			next := id[i] >> 3
			id[i] = id[i]<<5 | carry
			carry = next
		}
	}
	return id
}

// TestNewEventIDIsUUIDv7 (INC-20261213-enrol): every event id is a UUIDv7 (RFC 9562: 48 bits of Unix
// milliseconds, version 7, variant 10) rendered as conventions §3 says, so Control decodes it to that UUID.
// secruna 0.1.0 to 0.1.3 rendered 16 random bytes, and Control refused three ids in four.
func TestNewEventIDIsUUIDv7(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 20, 30, 0, 123e6, time.UTC)
	rnd := bytes.Repeat([]byte{0xff}, 10)
	id := eventIDAt(now, [10]byte(rnd))
	u := controlDecode(t, id)
	if ms := binary.BigEndian.Uint64(append([]byte{0, 0}, u[:6]...)); ms != uint64(now.UnixMilli()) {
		t.Errorf("%s: timestamp %d, want %d", id, ms, now.UnixMilli())
	}
	if u[6]>>4 != 7 || u[8]>>6 != 2 {
		t.Errorf("%s: version %d, variant %b; want 7 and 10", id, u[6]>>4, u[8]>>6)
	}
	if u[6]&0x0f != 0x0f || u[8]&0x3f != 0x3f || !bytes.Equal(u[9:], rnd[3:]) {
		t.Errorf("%s: the random bits are not kept: % x", id, u)
	}

	seen := map[string]bool{}
	before := time.Now().UnixMilli()
	for range 10000 {
		id := NewEventID()
		if !event.ValidID(id) || seen[id] {
			t.Fatalf("NewEventID() = %q: valid %v, repeated %v", id, event.ValidID(id), seen[id])
		}
		seen[id] = true
		u := controlDecode(t, id)
		ms := int64(binary.BigEndian.Uint64(append([]byte{0, 0}, u[:6]...))) //nolint:gosec // G115: 48 bits.
		if u[6]>>4 != 7 || u[8]>>6 != 2 || ms < before || ms > time.Now().UnixMilli() {
			t.Fatalf("NewEventID() = %q: version %d, variant %b, ms %d", id, u[6]>>4, u[8]>>6, ms)
		}
	}
}

// TestEventIDsComeFromNewEventID: no production code builds an event id itself; every writer (the hook, the
// guard commands, sync, the login wizard) takes NewEventID, so that one rendering reaches Control.
func TestEventIDsComeFromNewEventID(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".cache", ".git", "node_modules", "testdata", "bin", "dist":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.HasSuffix(path, filepath.Join("eventlog", "eventid.go")) {
			return nil
		}
		src, err := os.ReadFile(path) //nolint:gosec // G304: a source file of this module.
		if err != nil || !bytes.Contains(src, []byte(`"evt_`)) {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, src, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if b, ok := n.(*ast.BinaryExpr); ok && b.Op == token.ADD {
				if lit, ok := b.X.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					if s, _ := strconv.Unquote(lit.Value); s == "evt_" {
						t.Errorf("%s: builds an event id; use eventlog.NewEventID", path)
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
