// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"bytes"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/chain"
)

// propertyRuns is the number of generated logs per mutation; the generator is seeded with
// constants, so that every run checks the same inputs.
const propertyRuns = 40

// loc is one line of a log on disk.
type loc struct {
	file string
	line int // from 1
}

// readLog returns every line of every daily file in order, with its location.
func readLog(t *testing.T, home string) ([][]byte, []loc) {
	t.Helper()

	var (
		all  [][]byte
		locs []loc
	)

	for _, f := range eventFiles(t, home) {
		b, err := os.ReadFile(filepath.Join(home, "events", f))
		if err != nil {
			t.Fatal(err)
		}

		n := 0
		for line := range bytes.Lines(b) {
			n++
			all = append(all, bytes.Clone(line))
			locs = append(locs, loc{f, n})
		}
	}

	return all, locs
}

// writeLog writes lines back into the files of locs, in order: locs[i] receives lines[i]; a
// missing line (lines shorter than locs) is left out.
func writeLog(t *testing.T, home string, lines [][]byte, locs []loc) {
	t.Helper()

	files := map[string]*bytes.Buffer{}
	for i, l := range locs {
		if files[l.file] == nil {
			files[l.file] = &bytes.Buffer{}
		}

		if i < len(lines) {
			_, _ = files[l.file].Write(lines[i]) // a bytes.Buffer write does not fail
		}
	}

	for f, b := range files {
		if err := os.WriteFile(filepath.Join(home, "events", f), b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestVerifyDetectsOneMutation: in a generated log over two daily files, one modified byte, one
// removed record or two swapped records are detected at the right seq and line (guard-runtime
// §22 row "Hash chain"; acceptance criterion 3).
func TestVerifyDetectsOneMutation(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(239, 8)) //nolint:gosec // G404: deterministic test input, not a secret

	for run := range propertyRuns {
		n := 3 + r.IntN(10)
		k := 1 + r.IntN(n) // the seq that is mutated

		for _, mutation := range []string{"modify", "remove", "reorder"} {
			if mutation == "reorder" && k == n {
				k = n - 1
			}

			home := t.TempDir()
			clk := &testClock{now: day(24)}
			l := openLog(t, home, clk, nil)

			for i := range n {
				ts := day(23)
				if i >= n/2 {
					ts = day(24)
				}

				mustAppend(t, l, clk, ts, "test."+strings.Repeat("q", 1+r.IntN(8)))
			}

			lines, locs := readLog(t, home)
			want := chain.Failure{Seq: int64(k)}
			wantLoc := locs[k-1]

			switch mutation {
			case "modify": // a letter inside the error code: still valid JSON, so the hash fails
				i := bytes.Index(lines[k-1], []byte(`"test.q`)) + 6
				lines[k-1][i] = 'z'
				want.Reason = chain.ReasonHashMismatch
			case "remove":
				lines = append(lines[:k-1], lines[k:]...)
				want.Reason = chain.ReasonSeqGap

				if k == n { // a removed tail shows only against the head
					want.Reason, wantLoc = ReasonTailTruncated, loc{}
				}
			case "reorder":
				lines[k-1], lines[k] = lines[k], lines[k-1]
				want.Reason = chain.ReasonSeqGap
			}

			writeLog(t, home, lines, locs)

			rep, err := Verify(t.Context(), home)
			if err != nil {
				t.Fatalf("run %d %s seq %d of %d: Verify: %v", run, mutation, k, n, err)
			}

			got := loc{rep.File, rep.Line}
			if rep.Intact() || rep.Failure == nil || rep.Failure.Seq != want.Seq || rep.Failure.Reason != want.Reason ||
				got != wantLoc {
				t.Fatalf("run %d %s seq %d of %d: Verify = %q at %v, want %v at %v", run, mutation, k, n, rep, got, want, wantLoc)
			}

			if !strings.Contains(rep.String(), "seq ") {
				t.Errorf("failure line %q names no seq", rep)
			}
		}
	}
}

// TestVerifyReportLine: an intact log prints "chain intact · <n> records · head <short hash>";
// an empty log is not reported intact.
func TestVerifyReportLine(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	rep, err := Verify(t.Context(), home)
	if err == nil && rep.Intact() {
		t.Errorf("Verify of an empty log = %q, want not intact", rep)
	}

	mustAppend(t, l, clk, day(24), "test.a")
	mustAppend(t, l, clk, day(24), "test.b")

	rep = verifyIntact(t, home, 2)

	hash := readHead(t, home).Hash
	if want := "chain intact · 2 records · head " + hash[len("sha256:"):len("sha256:")+12]; rep.String() != want {
		t.Errorf("report line %q, want %q", rep, want)
	}
}
