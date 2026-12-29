// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"bytes"
	"context"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/secruna/secruna/pkg/chain"
)

// TestVerifyLineTooLong: a line longer than a record may be (16 KiB with its newline) fails
// verification at its seq with line_too_long, without reading it whole (SEC-4).
func TestVerifyLineTooLong(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	mustAppend(t, l, clk, day(24), "test.a")

	path := filepath.Join(home, "events", "2026-11-24.jsonl")

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.Write(append(bytes.Repeat([]byte("x"), 4*maxLine), '\n'))
	if err = errors.Join(err, f.Close()); err != nil {
		t.Fatal(err)
	}

	rep, err := Verify(t.Context(), home)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	if rep.Intact() || rep.Failure == nil || rep.Failure.Seq != 2 || rep.Failure.Reason != ReasonLineTooLong || rep.Line != 2 {
		t.Errorf("Verify = %q, want line_too_long at seq 2, line 2", rep)
	}
}

// TestVerifyHeadUnreadable: a head that does not parse is an error and a report that is not
// intact, never an intact report beside an error (fail closed).
func TestVerifyHeadUnreadable(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	mustAppend(t, l, clk, day(24), "test.a")

	if err := os.WriteFile(filepath.Join(home, "state", "chain-head.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := Verify(t.Context(), home)
	if err == nil || rep.Intact() || rep.ExitCode() != 1 {
		t.Errorf("Verify with an unreadable head = %q, %v; want an error and exit 1", rep, err)
	}
}

// TestVerifyHeadMissing: a log with records and no chain-head.json cannot show a truncated tail,
// so verification reports head_missing instead of intact (SEC-30).
func TestVerifyHeadMissing(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	mustAppend(t, l, clk, day(24), "test.a")
	mustAppend(t, l, clk, day(24), "test.b")

	if err := os.Remove(filepath.Join(home, "state", "chain-head.json")); err != nil {
		t.Fatal(err)
	}

	rep, err := Verify(t.Context(), home)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	if rep.Intact() || rep.Failure == nil || rep.Failure.Seq != 3 || rep.Failure.Reason != ReasonHeadMissing {
		t.Errorf("Verify without a head = %q, want head_missing at seq 3", rep)
	}
}

// TestVerifyHeadOlderHash: a head whose seq is inside the log must carry that record's hash.
func TestVerifyHeadOlderHash(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	mustAppend(t, l, clk, day(24), "test.a")

	headPath := filepath.Join(home, "state", "chain-head.json")

	old, err := os.ReadFile(headPath)
	if err != nil {
		t.Fatal(err)
	}

	mustAppend(t, l, clk, day(24), "test.b")

	second := lines(t, home, "2026-11-24.jsonl")[1].Hash
	if err := os.WriteFile(headPath, bytes.Replace(old, []byte(lines(t, home, "2026-11-24.jsonl")[0].Hash), []byte(second), 1), 0o600); err != nil { //nolint:gosec // G703: the head of the test log in a temporary directory.
		t.Fatal(err)
	}

	rep, err := Verify(t.Context(), home)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	if rep.Intact() || rep.Failure == nil || rep.Failure.Seq != 1 || rep.Failure.Reason != chain.ReasonHashMismatch {
		t.Errorf("Verify with a head of seq 1 and another hash = %q, want hash_mismatch at seq 1", rep)
	}
}

// TestVerifyConcurrentAppend: verification without the lock while another writer appends never
// reports a tail as truncated: it reads the head before the files (§8.8, NFR-3.5).
func TestVerifyConcurrentAppend(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	mustAppend(t, l, clk, day(24), "test.a")

	const appends = 300

	var wg sync.WaitGroup

	done := make(chan struct{})

	wg.Go(func() {
		defer close(done)

		for range appends {
			if err := l.Append(t.Context(), record(t, clk, day(24), "test.b")); err != nil {
				t.Errorf("Append: %v", err)

				return
			}
		}
	})

	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}

		rep, err := Verify(t.Context(), home)
		if err != nil || (rep.Failure != nil && rep.Failure.Reason == ReasonTailTruncated) {
			t.Errorf("Verify during appends = %q, %v; want no truncated tail", rep, err)

			break
		}
	}

	wg.Wait()
	verifyIntact(t, home, appends+1)
}

// TestVerifyArbitraryContent: any content of a daily file is verified without a panic, and a
// report is intact only when every line is complete and within the record limit (SEC-4,
// SEC-30). The contents are fixed seeds and seeded random mutations of a valid file.
func TestVerifyArbitraryContent(t *testing.T) {
	t.Parallel()

	seed := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, seed, clk, nil)

	for _, code := range []string{"test.a", "test.b"} {
		mustAppend(t, l, clk, day(24), code)
	}

	valid, err := os.ReadFile(filepath.Join(seed, "events", "2026-11-24.jsonl"))
	if err != nil {
		t.Fatal(err)
	}

	head, err := os.ReadFile(filepath.Join(seed, "state", "chain-head.json"))
	if err != nil {
		t.Fatal(err)
	}

	inputs := [][]byte{valid, valid[:len(valid)-3], []byte("{}\n"), []byte("\n\n"), nil, bytes.Repeat([]byte("x"), maxLine+1)}

	rng := rand.New(rand.NewPCG(239, 1)) //nolint:gosec // G404: deterministic test input, not a secret
	for range 200 {
		data := bytes.Clone(valid)

		switch rng.IntN(4) {
		case 0:
			data = data[:rng.IntN(len(data))]
		case 1:
			data[rng.IntN(len(data))] ^= byte(1 + rng.IntN(255)) //nolint:gosec // G115: the value is 1 to 255.
		case 2:
			i := rng.IntN(len(data))
			data = slices.Concat(data[:i], []byte("\n"), data[i:])
		default:
			data = make([]byte, rng.IntN(64))
			for i := range data {
				data[i] = byte(rng.IntN(256)) //nolint:gosec // G115: the value is 0 to 255.
			}
		}

		inputs = append(inputs, data)
	}

	for i, data := range inputs {
		home := t.TempDir()
		for _, dir := range []string{"events", "state"} {
			if err := os.Mkdir(filepath.Join(home, dir), 0o700); err != nil {
				t.Fatal(err)
			}
		}

		if err := os.WriteFile(filepath.Join(home, "events", "2026-11-24.jsonl"), data, 0o600); err != nil { //nolint:gosec // G703: a file of the test log in a temporary directory.
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(home, "state", "chain-head.json"), head, 0o600); err != nil { //nolint:gosec // G703: the head of the test log in a temporary directory.
			t.Fatal(err)
		}

		rep, err := Verify(t.Context(), home)
		_ = rep.String()

		if err != nil && rep.Intact() {
			t.Fatalf("input %d: intact report beside an error: %v", i, err)
		}

		if !rep.Intact() {
			continue
		}

		if !bytes.HasSuffix(data, []byte("\n")) {
			t.Fatalf("input %d: intact with a torn last line", i)
		}

		for line := range bytes.Lines(data) {
			if len(line) > maxLine {
				t.Fatalf("input %d: intact with a %d-byte line", i, len(line))
			}
		}
	}
}

// TestVerifyUnparsableLine: a complete line that is not a record is a failure, not an error: the
// report names the file and the line number, and the exit code is 1 (§8.8 steps 2 and 5). The same
// log without the line exits with 0.
func TestVerifyUnparsableLine(t *testing.T) {
	t.Parallel()

	for name, line := range map[string]string{
		"not JSON": "not json\n", "empty": "\n", "not an object": "[]\n", "no chain members": "{}\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			clk := &testClock{now: day(25)}
			l := openLog(t, home, clk, nil)

			mustAppend(t, l, clk, day(24), "test.a")
			mustAppend(t, l, clk, day(24), "test.b")
			mustAppend(t, l, clk, day(25), "test.c")

			if code := verifyIntact(t, home, 3).ExitCode(); code != 0 {
				t.Errorf("exit code of an intact log = %d, want 0", code)
			}

			path := filepath.Join(home, eventsDir, "2026-11-25.jsonl")

			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			if err := os.WriteFile(path, append(b, line...), 0o600); err != nil { //nolint:gosec // G703: a file of the test log in a temporary directory.
				t.Fatal(err)
			}

			rep, err := Verify(t.Context(), home)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}

			if want := "chain broken at seq 4: parse_error (2026-11-25.jsonl line 2)"; rep.String() != want || rep.ExitCode() != 1 {
				t.Errorf("Verify = %q with exit code %d, want %q with 1", rep, rep.ExitCode(), want)
			}
		})
	}
}

// TestVerifyStateFileTooLarge: a head or an anchor larger than a state file may be is an error and
// a report that is not intact, like one that does not parse.
func TestVerifyStateFileTooLarge(t *testing.T) {
	t.Parallel()

	for _, name := range []string{headFile, anchorFile} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			clk := &testClock{now: day(24)}
			l := openLog(t, home, clk, func(c *Config) { c.RetentionDays = 1 })

			appendDays(t, l, clk)

			if _, err := l.Prune(t.Context()); err != nil {
				t.Fatal(err)
			}

			path := filepath.Join(home, stateDir, name)

			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			b = append(b, bytes.Repeat([]byte(" "), maxState)...) // still one JSON object
			if err := os.WriteFile(path, b, 0o600); err != nil {  //nolint:gosec // G703: a state file of the test log in a temporary directory.
				t.Fatal(err)
			}

			rep, err := Verify(t.Context(), home)
			if err == nil || rep.Intact() {
				t.Errorf("Verify = %q, %v; want an error and not intact", rep, err)
			}
		})
	}
}

// cancelAfter is a context that is cancelled once Err was asked n times.
type cancelAfter struct {
	context.Context
	n int
}

func (c *cancelAfter) Err() error {
	if c.n--; c.n < 0 {
		return context.Canceled
	}

	return nil
}

// TestVerifyCancelledInsideFile: a daily file has no size limit, so a cancelled verification stops
// between two records, not only between two files, and is an error.
func TestVerifyCancelledInsideFile(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	for range 20 {
		mustAppend(t, l, clk, day(24), "test.a")
	}

	rep, err := Verify(&cancelAfter{Context: t.Context(), n: 10}, home)
	if !errors.Is(err, context.Canceled) || rep.Intact() {
		t.Errorf("Verify = %q, %v; want context.Canceled and not intact", rep, err)
	}
}
