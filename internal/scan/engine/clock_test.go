// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine_test

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/engine"
)

func fixedClock(at time.Time) engine.Clock { return func() time.Time { return at } }

// TestStartRunReadsTheUTCDateOrToday: the date is the UTC date of the one
// clock reading; --today replaces it and is marked as fixed
// (scan-engine §5.7).
func TestStartRunReadsTheUTCDateOrToday(t *testing.T) {
	t.Parallel()

	// 23:30 on 2027-01-09 in UTC-5 is 04:30 on 2027-01-10 in UTC.
	at := time.Date(2027, 1, 9, 23, 30, 0, 0, time.FixedZone("UTC-5", -5*3600))

	for _, tc := range []struct {
		name, today string
		want        engine.Start
	}{
		{"clock", "", engine.Start{At: at.UTC(), Today: "2027-01-10"}},
		{"today", "2027-01-15", engine.Start{At: at.UTC(), Today: "2027-01-15", Fixed: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := engine.StartRun(fixedClock(at), tc.today)
			if err != nil {
				t.Fatalf("StartRun: %v", err)
			}

			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("StartRun (-want +got):\n%s", diff)
			}

			if got.At.Location() != time.UTC {
				t.Errorf("At is in %v, want UTC", got.At.Location())
			}
		})
	}
}

// TestStartRunRefusesABadToday: a --today that is not a valid YYYY-MM-DD is
// an error, never a silent fall back to the clock; the error text does not
// echo the value.
func TestStartRunRefusesABadToday(t *testing.T) {
	t.Parallel()

	at := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)

	for _, bad := range []string{"2027-1-15", "2027-02-30", "15.01.2027", "2027-01-15T00:00:00Z", " 2027-01-15", "tomorrow"} {
		_, err := engine.StartRun(fixedClock(at), bad)
		if !errors.Is(err, engine.ErrDate) {
			t.Errorf("StartRun(%q) error = %v, want ErrDate", bad, err)
		}

		if err != nil && strings.Contains(err.Error(), bad) {
			t.Errorf("error %q echoes the value", err)
		}
	}

	if _, err := engine.StartRun(nil, ""); err == nil {
		t.Error("StartRun without a clock succeeded")
	}
}

// TestExpiredIsInclusive: an entry applies through its expires date
// (scan-engine §7.1); an invalid date is an error, never "applies".
func TestExpiredIsInclusive(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		expires, today string
		want           bool
	}{
		{"2027-01-15", "2027-01-14", false},
		{"2027-01-15", "2027-01-15", false},
		{"2027-01-15", "2027-01-16", true},
		{"2026-12-31", "2027-01-01", true},
	} {
		got, err := engine.Expired(tc.expires, tc.today)
		if err != nil || got != tc.want {
			t.Errorf("Expired(%s, %s) = %v, %v; want %v", tc.expires, tc.today, got, err, tc.want)
		}
	}

	for _, tc := range [][2]string{{"2027-13-01", "2027-01-15"}, {"2027-01-15", ""}, {"", "2027-01-15"}} {
		if _, err := engine.Expired(tc[0], tc[1]); !errors.Is(err, engine.ErrDate) {
			t.Errorf("Expired(%q, %q) error = %v, want ErrDate", tc[0], tc[1], err)
		}
	}
}

// TestSingleClockAccess is a structure test:
// in the non-test Go files of internal/scan the clock is read in exactly one
// place, engine/clock.go (see clockReads for what counts as a read); a file
// time is read only where the expected list gives the reason.
func TestSingleClockAccess(t *testing.T) {
	t.Parallel()

	var found []string

	fset := token.NewFileSet()

	err := filepath.WalkDir("..", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}

		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}

		for _, r := range clockReads(f) {
			found = append(found, filepath.ToSlash(p)+": "+r)
		}

		return nil
	})
	if err != nil {
		t.Fatalf("walk internal/scan: %v", err)
	}

	want := []string{
		"../engine/clock.go: time.Now",
		// The age of a leftover temporary file, measured against the caller's clock reading, decides
		// only whether feed update removes the file; no result or feed date depends on it.
		"../feed/update.go: ModTime",
	}
	if diff := cmp.Diff(want, found); diff != "" {
		t.Errorf("clock accesses in internal/scan (-want +got):\n%s", diff)
	}
}

// TestClockReadsDetects: the structure test sees a clock read under any
// import name, through a dot-import, through a timer, and through a file
// time that could stand in for "now"; a pure time value is not a read.
func TestClockReadsDetects(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"plain", `import "time"; var _ = time.Now()`, []string{"time.Now"}},
		{"renamed", `import tm "time"; var _ = tm.Since(tm.Time{})`, []string{"time.Since"}},
		{"dot import", `import . "time"; var _ = Now()`, []string{"dot-import of time"}},
		{"timer", `import "time"; var _ = time.After(1)`, []string{"time.After"}},
		{"file time", `import "os"; func f(fi os.FileInfo) { _ = fi.ModTime() }`, []string{"ModTime"}},
		{"pure value", `import "time"; var _ = time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC)`, nil},
		{"blank import", `import _ "time"`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x; "+tc.src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}

			if diff := cmp.Diff(tc.want, clockReads(f)); diff != "" {
				t.Errorf("clockReads (-want +got):\n%s", diff)
			}
		})
	}
}

// clockReads returns the clock reads of f: a selector on package time,
// under any import name, of a function that reads the clock or waits on
// it; a dot-import of time, which hides the package
// name from that check and is refused outright; and any ModTime selector,
// because a file time can stand in for "now" (a legitimate use is added to
// the expected list of TestSingleClockAccess with a reason).
func clockReads(f *ast.File) []string {
	var found []string

	clockFuncs := []string{"Now", "Since", "Until", "After", "AfterFunc", "Tick", "NewTimer", "NewTicker", "Sleep"}

	names := timeImportNames(f)
	if slices.Contains(names, ".") {
		found = append(found, "dot-import of time")
	}

	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}

		if sel.Sel.Name == "ModTime" {
			found = append(found, "ModTime")
		}

		if id, ok := sel.X.(*ast.Ident); ok && slices.Contains(names, id.Name) && slices.Contains(clockFuncs, sel.Sel.Name) {
			found = append(found, "time."+sel.Sel.Name)
		}

		return true
	})

	return found
}

// timeImportNames returns the names under which f imports package time.
func timeImportNames(f *ast.File) []string {
	var names []string

	for _, imp := range f.Imports {
		if p, err := strconv.Unquote(imp.Path.Value); err != nil || p != "time" {
			continue
		}

		switch {
		case imp.Name == nil:
			names = append(names, "time")
		case imp.Name.Name != "_":
			names = append(names, imp.Name.Name)
		}
	}

	return names
}
