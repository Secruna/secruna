// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// maxMatrix bounds matrix.json and docs/compatibility.md.
const maxMatrix = 8 << 20

func main() {
	os.Exit(execute(os.Args[1:], time.Now().UTC(), os.Stderr))
}

func execute(args []string, now time.Time, stderr io.Writer) int {
	mode := "gen"
	if len(args) > 0 && (args[0] == "record" || args[0] == "check") {
		mode, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("compat "+mode, flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "repository root")
	date := fs.String("date", now.Format(time.DateOnly), "record: date of the run (YYYY-MM-DD)")
	versionsDir := fs.String("versions", "", "record: directory with one --version output per client")
	suitesDir := fs.String("suites", "", "record: directory with one go test -json output per suite")
	summary := fs.String("summary", "", "record: append the run's Markdown summary to this file")
	titleFile := fs.String("title", "", "record: write the issue title of a failed run to this file")
	today := fs.String("today", now.Format(time.DateOnly), "check: today's date (YYYY-MM-DD)")
	maxAge := fs.Int("max-age", 14, "check: the oldest accepted last passing run, in days")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	fail := func(err error) int {
		_, _ = fmt.Fprintf(stderr, "compat %s: %v\n", mode, err)
		return 2
	}
	switch mode {
	case "check":
		t, err := time.Parse(time.DateOnly, *today)
		if err != nil {
			return fail(errors.New("-today is not YYYY-MM-DD"))
		}
		md, err := readBounded(filepath.Join(*root, mdPath))
		if err == nil {
			err = checkFresh(md, t, *maxAge)
		}
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "compat check: %v\n", err)
			return 1
		}
		return 0
	case "record":
		if _, err := time.Parse(time.DateOnly, *date); err != nil || *versionsDir == "" || *suitesDir == "" {
			return fail(errors.New("record needs -date YYYY-MM-DD, -versions and -suites"))
		}
		m, err := readMatrix(filepath.Join(*root, matrixPath))
		if err != nil {
			return fail(err)
		}
		r := record(*date, readDir(*versionsDir, clientKeys()), readDir(*suitesDir, suiteList()))
		if err := write(*root, addRun(m, r)); err != nil {
			return fail(err)
		}
		if err := appendFile(*summary, runSummary(r)); err != nil {
			return fail(err)
		}
		if title := issueTitle(r); title != "" {
			if *titleFile != "" {
				if err := os.WriteFile(*titleFile, []byte(title+"\n"), 0o600); err != nil { //nolint:gosec // G703: the path is the operator's -title flag of this build tool
					return fail(err)
				}
			}
			return 1
		}
		return 0
	}
	m, err := readMatrix(filepath.Join(*root, matrixPath))
	if err == nil {
		err = write(*root, m)
	}
	if err != nil {
		return fail(err)
	}
	return 0
}

func clientKeys() []string {
	keys := make([]string, 0, len(clientList()))
	for _, c := range clientList() {
		keys = append(keys, c.key)
	}
	return keys
}

// readDir reads the files of names in dir; a file that is absent or unreadable is left out (its
// client or suite then fails).
func readDir(dir string, names []string) map[string][]byte {
	out := map[string][]byte{}
	for _, n := range names {
		if b, err := readBounded(filepath.Join(dir, n)); err == nil {
			out[n] = b
		}
	}
	return out
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path)) //nolint:gosec // G703: paths are the operator's flags or fixed repository paths
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", filepath.Base(path), err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxSuiteOutput+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", filepath.Base(path), err)
	}
	return b, nil
}

func readMatrix(path string) (Matrix, error) {
	b, err := readBounded(path)
	if err != nil {
		return Matrix{}, err
	}
	if len(b) > maxMatrix {
		return Matrix{}, errors.New("matrix.json is too large")
	}
	var m Matrix
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Matrix{}, fmt.Errorf("matrix.json: %w", err)
	}
	return m, nil
}

// write writes matrix.json, docs/compatibility.md and internal/cli/compat.gen.go.
func write(root string, m Matrix) error {
	if m.Runs == nil {
		m.Runs = []Run{}
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("encode matrix: %w", err)
	}
	src, err := goSource(m)
	if err != nil {
		return err
	}
	for path, b := range map[string][]byte{matrixPath: append(data, '\n'), mdPath: []byte(markdown(m)), goPath: src} {
		if err := os.WriteFile(filepath.Join(root, path), b, 0o644); err != nil { //nolint:gosec // G306: committed, non-secret repository files are world-readable by design
			return fmt.Errorf("write %s: %w", path, err)
		}
	}
	return nil
}

// runSummary is the job summary of one run: the installed versions and the per-suite results.
func runSummary(r Run) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "## Compatibility run %s\n\n| Client | Installed version | Result |\n|---|---|---|\n", r.Date)
	for _, c := range r.Clients {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", nameOf(c.Client), c.Version, c.Result)
	}
	b.WriteString("\n| Suite | Result |\n|---|---|\n")
	for _, s := range r.Suites {
		fmt.Fprintf(&b, "| %s | %s |\n", s.Suite, s.Result)
	}
	b.WriteString("\n")
	b.WriteString(codexLimit + "\n\n")
	return b.String()
}

func appendFile(path, text string) error {
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(filepath.Clean(path), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // G703: the path is the operator's -summary flag of this build tool
	if err != nil {
		return fmt.Errorf("summary: %w", err)
	}
	if _, err := f.WriteString(text); err != nil {
		_ = f.Close()
		return fmt.Errorf("summary: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("summary: %w", err)
	}
	return nil
}
