// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package frameworks

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"go/scanner"
	"go/token"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// Rules a finding names.
const (
	RuleNoReviewer       = "released-without-reviewer"
	RuleNoAuthor         = "missing-mapping-author"
	RuleReviewerIsAuthor = "reviewer-is-mapping-author"
	RuleNoLicenceNote    = "missing-licence-note"
	RuleReleasedEdited   = "released-file-edited-not-versioned"
	RuleForbiddenWord    = "forbidden-word"
	RuleUnparsable       = "unparsable-mapping"
	RulePathMismatch     = "path-not-key-and-version"
	RuleKeyLiteral       = "framework-key-literal-in-code"
)

// maxFile bounds one mapping or source file; a larger one is a finding or an error, never skipped.
const maxFile = 4 << 20

// forbidden holds the words that no framework file may contain (case-insensitive, whole words).
var forbidden = regexp.MustCompile(`(?i)\b(?:compliant|compliance\s+achieved|conforms|conformant|meets|passes|passed|certified|guaranteed)\b`)

// Finding is one violation: the file (relative to the mapping directory, or the walked path for code) and the rule.
type Finding struct {
	File string
	Rule string
}

type mapping struct {
	Key           string `yaml:"key"`
	Version       string `yaml:"version"`
	Status        string `yaml:"status"`
	LicenceNote   string `yaml:"licence_note"`
	MappingAuthor string `yaml:"mapping_author"`
	Reviewer      *struct {
		Name string `yaml:"name"`
	} `yaml:"reviewer"`
}

// Check runs the gate over the mapping directory, the base revision of it, and the Go code under code.
func Check(mappings, base string, code []string) ([]Finding, error) {
	head, err := readTree(mappings)
	if err != nil {
		return nil, err
	}

	old, err := readTree(base)
	if err != nil {
		return nil, err
	}

	var (
		findings []Finding
		keys     []string
	)

	for _, rel := range slices.Sorted(maps.Keys(head)) {
		data := head[rel]
		add := func(rule string) { findings = append(findings, Finding{File: rel, Rule: rule}) }

		if forbidden.Match(data) {
			add(RuleForbiddenWord)
		}

		if strings.HasPrefix(filepath.Base(rel), "_") {
			continue
		}

		var m mapping
		if err := yaml.Unmarshal(data, &m); err != nil || m.Key == "" {
			add(RuleUnparsable)
			continue
		}

		keys = append(keys, m.Key)

		if rel != m.Key+"/"+m.Version+".yaml" {
			add(RulePathMismatch)
		}

		author := strings.Join(strings.Fields(m.MappingAuthor), " ")
		if author == "" {
			add(RuleNoAuthor)
		}

		if m.Status == "released" {
			switch {
			case m.Reviewer == nil || strings.TrimSpace(m.Reviewer.Name) == "":
				add(RuleNoReviewer)
			case strings.EqualFold(strings.Join(strings.Fields(m.Reviewer.Name), " "), author):
				add(RuleReviewerIsAuthor)
			}
		}

		if strings.TrimSpace(m.LicenceNote) == "" {
			add(RuleNoLicenceNote)
		}
	}

	// A file released in the base revision is never edited or removed; a change is a new version file.
	for _, rel := range slices.Sorted(maps.Keys(old)) {
		var m mapping
		if strings.HasPrefix(filepath.Base(rel), "_") || (yaml.Unmarshal(old[rel], &m) == nil && m.Status != "released") {
			continue
		}

		if now, ok := head[rel]; !ok || !bytes.Equal(now, old[rel]) {
			findings = append(findings, Finding{File: rel, Rule: RuleReleasedEdited})
		}
	}

	slices.SortStableFunc(findings, func(a, b Finding) int { return strings.Compare(a.File, b.File) })

	for _, dir := range code {
		hits, err := keyLiterals(dir, mappings, keys)
		if err != nil {
			return nil, err
		}

		findings = append(findings, hits...)
	}

	return findings, nil
}

// readTree reads every *.yaml file below dir, keyed by its slash-separated path relative to dir.
func readTree(dir string) (map[string][]byte, error) {
	files := map[string][]byte{}

	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return err
		}

		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}

		data, err := readBounded(path)
		files[filepath.ToSlash(rel)] = data

		return err
	})
	if err != nil {
		return nil, fmt.Errorf("frameworks: %w", err)
	}

	return files, nil
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}

	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && len(data) > maxFile {
		err = fmt.Errorf("%s exceeds %d bytes", path, maxFile)
	}

	return data, err
}

// keyLiterals returns a finding for every Go file below dir (outside the mapping directory and testdata) with a
// string literal that contains a framework key as a whole token.
func keyLiterals(dir, mappings string, keys []string) ([]Finding, error) {
	skip, err := filepath.Abs(mappings)
	if err != nil {
		return nil, err
	}

	var findings []Finding

	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() {
			abs, err := filepath.Abs(path)
			if err == nil && path != dir && (abs == skip || d.Name() == "testdata" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}

			return err
		}

		if !strings.HasSuffix(path, ".go") {
			return nil
		}

		src, err := readBounded(path)
		if err != nil {
			return err
		}

		if hasKeyLiteral(src, keys) {
			findings = append(findings, Finding{File: path, Rule: RuleKeyLiteral})
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("frameworks: %w", err)
	}

	return findings, nil
}

func hasKeyLiteral(src []byte, keys []string) bool {
	var s scanner.Scanner

	s.Init(token.NewFileSet().AddFile("", -1, len(src)), src, nil, 0)

	for {
		_, tok, lit := s.Scan()
		if tok == token.EOF {
			return false
		}

		if tok != token.STRING {
			continue
		}

		if v, err := strconv.Unquote(lit); err == nil {
			lit = v
		}

		for _, k := range keys {
			if regexp.MustCompile(`(^|[^a-z0-9])` + regexp.QuoteMeta(k) + `($|[^a-z0-9])`).MatchString(lit) {
				return true
			}
		}
	}
}

type dirs []string

func (d *dirs) String() string { return strings.Join(*d, ",") }

func (d *dirs) Set(v string) error { *d = append(*d, v); return nil }

// Main runs the gate. Exit codes: 0 clean, 1 violation, 2 the gate could not run, 3 internal error.
func Main(_ context.Context, args []string, stdout, stderr io.Writer) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	var (
		mappings, base string
		code           dirs
	)

	flags := flag.NewFlagSet("frameworks", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&mappings, "mappings", "", "directory of the framework mappings (<key>/<version>.yaml)")
	flags.StringVar(&base, "base", "", "the mapping directory as of the base revision")
	flags.Var(&code, "code", "directory of Go code that may not name a framework key (repeatable)")

	if err := flags.Parse(args); err != nil || mappings == "" || base == "" {
		errOut.Printf("frameworks: could not run: -mappings and -base are required\n")
		return kit.ExitCannotRun
	}

	head, err := readTree(mappings)
	if err == nil && len(head) == 0 {
		err = errors.New("no mapping or claims file found")
	}

	var findings []Finding
	if err == nil {
		findings, err = Check(mappings, base, code)
	}

	if err != nil {
		errOut.Printf("frameworks: could not run: %v\n", err)
		return kit.ExitCannotRun
	}

	for _, f := range findings {
		out.Printf("%s: %s\n", f.File, f.Rule)
	}

	out.Printf("frameworks: %d files checked, %d findings\n", len(head), len(findings))

	switch {
	case out.Err() != nil || errOut.Err() != nil:
		return kit.ExitInternal
	case len(findings) > 0:
		return kit.ExitViolation
	default:
		return kit.ExitClean
	}
}
