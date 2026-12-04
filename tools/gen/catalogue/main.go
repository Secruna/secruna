// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// The files, relative to the repository root.
const (
	docPath = "testdata/catalogue/source.md"
	tsvPath = "testdata/catalogue/rules.tsv"
)

// maxDocSize bounds the catalogue read.
const maxDocSize = 1 << 20

const (
	heading   = "## 5. Rule summary"
	header    = "| ID | Title | Target | Pri | Default severity | ASI | Release |"
	separator = "|---|---|---|---|---|---|---|"
	tsvHeader = "id\ttitle\ttarget\tpriority\tdefault_severity\tasi\trelease\n"
)

var ruleID = regexp.MustCompile(`^SCN-\d{3}$`)

func main() {
	os.Exit(run(".", os.Args[1:], os.Stdout, os.Stderr))
}

// run writes the copy of §5 below root, or with -check compares it. Exit
// codes: 0 written or equal, 1 the copy differs, 2 refused or could not run.
func run(root string, args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("catalogue", flag.ContinueOnError)
	fl.SetOutput(stderr)
	check := fl.Bool("check", false, "fail when the copy differs from the document")

	if err := fl.Parse(args); err != nil || fl.NArg() != 0 {
		return 2
	}

	doc, err := readBounded(filepath.Join(root, docPath))
	if err == nil {
		doc, err = extract(doc)
	}

	if err != nil {
		_, _ = fmt.Fprintf(stderr, "catalogue: %v\n", err)

		return 2
	}

	dst := filepath.Join(root, tsvPath)

	if *check {
		got, err := readBounded(dst)
		if err != nil || !bytes.Equal(got, doc) {
			_, _ = fmt.Fprintf(stderr, "catalogue: %s differs from §5 of %s; run go run ./tools/gen/catalogue\n", tsvPath, docPath)

			return 1
		}

		return 0
	}

	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil { //nolint:gosec // G301: a test data directory of the repository
		_, _ = fmt.Fprintf(stderr, "catalogue: %v\n", err)

		return 2
	}

	if err := os.WriteFile(dst, doc, 0o644); err != nil { //nolint:gosec // G306: a non-secret test data file of the repository
		_, _ = fmt.Fprintf(stderr, "catalogue: %v\n", err)

		return 2
	}

	_, _ = fmt.Fprintf(stdout, "catalogue: §5 of %s copied to %s\n", docPath, tsvPath)

	return 0
}

// extract returns the rule summary table of §5 as tab-separated values,
// with a header line. Errors name line numbers, never content.
func extract(doc []byte) ([]byte, error) {
	if len(doc) > maxDocSize {
		return nil, fmt.Errorf("catalogue larger than %d bytes", maxDocSize)
	}

	lines := strings.Split(string(doc), "\n")

	start := -1
	for i, l := range lines {
		if l == heading {
			start = i

			break
		}
	}

	if start < 0 {
		return nil, errors.New("no section " + heading)
	}

	i := start + 1
	for i < len(lines) && lines[i] == "" {
		i++
	}

	if i+1 >= len(lines) || lines[i] != header || lines[i+1] != separator {
		return nil, fmt.Errorf("line %d: §5 does not start with the expected table header", i+1)
	}

	out := bytes.NewBufferString(tsvHeader)
	seen := map[string]bool{}

	for i += 2; i < len(lines) && strings.HasPrefix(lines[i], "|"); i++ {
		cells, err := row(lines[i])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}

		if seen[cells[0]] {
			return nil, fmt.Errorf("line %d: duplicate rule id", i+1)
		}

		seen[cells[0]] = true

		out.WriteString(strings.Join(cells, "\t") + "\n")
	}

	if len(seen) == 0 || i >= len(lines) {
		return nil, errors.New("§5 table has no rows or is not followed by a line")
	}

	return out.Bytes(), nil
}

// row splits one table row into its seven cells.
func row(line string) ([]string, error) {
	if !strings.HasPrefix(line, "| ") || !strings.HasSuffix(line, " |") || strings.ContainsAny(line, "\t\r\\") {
		return nil, errors.New("not a plain table row")
	}

	cells := strings.Split(line[2:len(line)-2], " | ")
	if len(cells) != 7 {
		return nil, fmt.Errorf("%d cells, want 7", len(cells))
	}

	for _, c := range cells {
		if strings.TrimSpace(c) != c || c == "" || strings.Contains(c, "|") {
			return nil, errors.New("empty or unpadded cell")
		}
	}

	if !ruleID.MatchString(cells[0]) {
		return nil, errors.New("first cell is not a rule id")
	}

	return cells, nil
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a fixed path below the repository root
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxDocSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	if len(data) > maxDocSize {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, maxDocSize)
	}

	return data, nil
}
