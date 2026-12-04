// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package kit_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

type failingWriter struct{ calls int }

var errWrite = errors.New("write failed")

func (f *failingWriter) Write([]byte) (int, error) {
	f.calls++

	return 0, errWrite
}

func TestSplitNULSortsAndDropsEmptyAndDuplicateEntries(t *testing.T) {
	t.Parallel()

	got := kit.SplitNUL([]byte("b.go\x00a.go\x00\x00b.go\x00"))
	if want := []string{"a.go", "b.go"}; !slices.Equal(got, want) {
		t.Fatalf("SplitNUL = %q, want %q", got, want)
	}
}

func TestPrinterKeepsTheFirstErrorAndStopsWriting(t *testing.T) {
	t.Parallel()

	w := &failingWriter{}
	p := kit.NewPrinter(w)

	p.Printf("one\n")
	p.Printf("two\n")

	if !errors.Is(p.Err(), errWrite) {
		t.Fatalf("Err = %v, want %v", p.Err(), errWrite)
	}

	if w.calls != 1 {
		t.Fatalf("writer called %d times, want 1", w.calls)
	}
}

func TestFilesListsThisRepository(t *testing.T) {
	t.Parallel()

	files, err := kit.Files(context.Background(), "../../..")
	if err != nil {
		t.Fatalf("Files: %v", err)
	}

	if !slices.Contains(files, "go.mod") {
		t.Fatalf("go.mod is missing from the %d files listed", len(files))
	}
}
