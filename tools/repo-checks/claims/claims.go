// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claims

import (
	"cmp"
	"context"
	_ "embed" // The word list is data.
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

//go:embed wordlist.txt
var wordList string

// maxQuoted is the number of quoted prohibitions the repository may hold
// (claims-register.md §5, rule 3).
const maxQuoted = 10

// maxFileSize bounds what the check reads from one file.
const maxFileSize = 4 << 20

var errNoWords = errors.New("the forbidden-word list is empty")

// modulePath is the accepted form of -module: slash-separated elements of
// letters, digits, dots, hyphens and underscores, without a leading or
// trailing slash.
var modulePath = regexp.MustCompile(`^[A-Za-z0-9._~-]+(/[A-Za-z0-9._~-]+)*$`)

type lister func(ctx context.Context, root string) ([]string, error)

// finding is one failure, in the fields of the JSON format of
// claims-register.md §6.
type finding struct {
	Code    string `json:"code"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	ID      string `json:"id"`
	Message string `json:"message"`
}

func (f finding) String() string {
	if f.File == "" {
		return f.Code + " " + f.Message
	}

	return fmt.Sprintf("%s %s:%d: %s", f.Code, f.File, f.Line, f.Message)
}

type counts struct {
	Rows         int `json:"rows"`
	Markers      int `json:"markers"`
	FilesScanned int `json:"files_scanned"`
	Quoted       int `json:"quoted"`

	// listed holds one line per marker of an active row, with its backing.
	// The JSON format keeps its schema.
	listed []string
}

type options struct {
	root, register, format string

	// module is the module path of the repository under root: a test backing
	// counts only when the manifest lists it under this module.
	module string

	// include, when not empty, limits the scanned files to those under one of
	// these repository-relative prefixes.
	include []string

	// nested lists repositories checked out below the root: a test backing
	// under one of their directories counts only when that repository's own
	// manifest lists it under its module.
	nested []nestedRepo
}

// nestedRepo is one -nested value: a repository-relative directory and the
// module of the repository checked out there.
type nestedRepo struct{ dir, module string }

// defaultModule is the module of this repository.
const defaultModule = "github.com/secruna/secruna"

// prefixes is a repeatable string flag.
type prefixes []string

func (p *prefixes) String() string { return strings.Join(*p, ",") }

func (p *prefixes) Set(value string) error {
	*p = append(*p, value)

	return nil
}

// Main runs the check over the files that git lists and returns its exit
// code: 0 clean, 1 findings, 2 the check could not run, 3 internal error.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return run(ctx, args, stdout, stderr, kit.Files)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, list lister) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	opts, ok := parseFlags(args, stderr)
	if !ok {
		return kit.ExitCannotRun
	}

	findings, tally, err := inspect(ctx, opts, list)
	if err != nil {
		errOut.Printf("claims: %v\n", err)

		return kit.ExitCannotRun
	}

	slices.SortStableFunc(findings, func(a, b finding) int {
		return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Code, b.Code))
	})

	report(out, opts.format, findings, tally)

	switch {
	case out.Err() != nil || errOut.Err() != nil:
		return kit.ExitInternal
	case len(findings) > 0:
		return kit.ExitViolation
	default:
		return kit.ExitClean
	}
}

func parseFlags(args []string, stderr io.Writer) (options, bool) {
	var opts options

	flags := flag.NewFlagSet("claims", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&opts.root, "root", ".", "repository root")
	flags.StringVar(&opts.register, "register", "docs/claims.md", "the register, relative to the root")
	flags.StringVar(&opts.format, "format", "text", "text or json")
	flags.StringVar(&opts.module, "module", defaultModule, "module path under which the manifest lists the backing tests")
	flags.Var((*prefixes)(&opts.include), "include", "scan only files under this repository-relative prefix (repeatable)")

	var nested prefixes

	flags.Var(&nested, "nested", "dir=module: back tests under dir by the manifest of the repository checked out there (repeatable)")

	if err := flags.Parse(args); err != nil {
		return opts, false
	}

	if flags.NArg() != 0 {
		_, _ = fmt.Fprintf(stderr, "claims: unexpected argument %q\n", flags.Arg(0))

		return opts, false
	}

	if opts.format != "text" && opts.format != "json" {
		_, _ = fmt.Fprintf(stderr, "claims: unknown format %q (text or json)\n", opts.format)

		return opts, false
	}

	if !modulePath.MatchString(opts.module) {
		_, _ = fmt.Fprintf(stderr, "claims: invalid module %q\n", opts.module)

		return opts, false
	}

	for i, prefix := range opts.include {
		// Cleaned, "./docs/x/" and "docs/x" name the same directory as
		// "docs/x/"; "." would select every file and narrows nothing.
		clean := filepath.Clean(filepath.FromSlash(prefix))
		if prefix == "" || clean == "." || !filepath.IsLocal(clean) {
			_, _ = fmt.Fprintf(stderr, "claims: -include %q is not a path inside the repository\n", prefix)

			return opts, false
		}

		opts.include[i] = filepath.ToSlash(clean)
	}

	for _, value := range nested {
		dir, module, found := strings.Cut(value, "=")
		dir = filepath.ToSlash(filepath.Clean(filepath.FromSlash(dir)))

		if !found || dir == "." || !filepath.IsLocal(filepath.FromSlash(dir)) || !modulePath.MatchString(module) {
			_, _ = fmt.Fprintf(stderr, "claims: -nested %q is not dir=module with a directory inside the repository\n", value)

			return opts, false
		}

		opts.nested = append(opts.nested, nestedRepo{dir: dir, module: module})
	}

	opts.register = filepath.ToSlash(filepath.Clean(opts.register))

	return opts, true
}

// inspect gathers every finding. An error means the check could not run.
func inspect(ctx context.Context, opts options, list lister) ([]finding, counts, error) {
	var tally counts

	words, err := parseWordList(wordList)
	if err != nil {
		return nil, tally, err
	}

	words = active(words)

	content, err := readFile(opts.root, opts.register)
	if err != nil {
		return nil, tally, fmt.Errorf("cannot read the register %s: %w", opts.register, err)
	}

	reg, err := parseRegister(opts.register, content)
	if err != nil {
		return nil, tally, err
	}

	files, err := list(ctx, opts.root)
	if err != nil {
		return nil, tally, fmt.Errorf("list files: %w", err)
	}

	findings := reg.findings

	var markers []marker

	selected := make([]int, len(opts.include))

	for _, path := range files {
		scan, withMarkers := scanned(path, opts.register)
		if !scan || !included(opts.include, selected, path) {
			continue
		}

		text, err := readFile(opts.root, path)
		if err != nil {
			return nil, tally, fmt.Errorf("cannot read %s: %w", path, err)
		}

		result := scanText(path, text, words, withMarkers)
		findings = append(findings, result.findings...)
		markers = append(markers, result.markers...)
		tally.Quoted += result.quoted
		tally.FilesScanned++
	}

	// A prefix that selects nothing would let the check pass over no text.
	for i, n := range selected {
		if n == 0 {
			return nil, tally, fmt.Errorf("-include %q selects no scanned file", opts.include[i])
		}
	}

	if tally.Quoted > maxQuoted {
		findings = append(findings, finding{Code: "CLAIM007", Message: fmt.Sprintf("quoted prohibitions: %d (limit %d)", tally.Quoted, maxQuoted)})
	}

	findings = append(findings, crossCheck(opts, reg, markers)...)
	tally.Rows, tally.Markers = len(reg.rows), len(markers)
	tally.listed = listing(reg, markers)

	return findings, tally, nil
}

// included reports whether a file is the path of one of the cleaned prefixes
// or lies below it, counting the match in selected; no prefixes include every
// file. A prefix matches whole path elements: "docs/a" selects "docs/a/x.md",
// not "docs/ab/x.md".
func included(include []string, selected []int, file string) bool {
	if len(include) == 0 {
		return true
	}

	found := false

	for i, prefix := range include {
		if file == prefix || strings.HasPrefix(file, prefix+"/") {
			selected[i]++
			found = true
		}
	}

	return found
}

func report(out *kit.Printer, format string, findings []finding, tally counts) {
	if format == "json" {
		encoded, err := json.MarshalIndent(struct {
			Schema   string    `json:"schema"`
			Check    string    `json:"check"`
			Findings []finding `json:"findings"`
			Counts   counts    `json:"counts"`
		}{"secruna.repo-check/v1", "claims", append([]finding{}, findings...), tally}, "", "  ")
		if err != nil {
			out.Printf("%v", err) // unreachable: every field is a string or a number

			return
		}

		out.Printf("%s\n", encoded)

		return
	}

	for _, line := range tally.listed {
		out.Printf("%s\n", line)
	}

	for _, f := range findings {
		out.Printf("%s\n", f)
	}

	out.Printf("claims: %d rows, %d markers, %d files scanned, quoted prohibitions: %d (limit %d), %d findings\n",
		tally.Rows, tally.Markers, tally.FilesScanned, tally.Quoted, maxQuoted, len(findings))
}

// listing returns "claim <id> <file>:<line> backed by <backing>" for every
// marker whose row is active and well formed, sorted by file and line.
func listing(reg *register, markers []marker) []string {
	sorted := slices.Clone(markers)
	slices.SortStableFunc(sorted, func(a, b marker) int {
		return cmp.Or(cmp.Compare(a.file, b.file), cmp.Compare(a.line, b.line), cmp.Compare(a.id, b.id))
	})

	var lines []string

	for _, m := range sorted {
		if r := reg.byID[m.id]; r != nil && !r.malformed && r.status == "active" {
			lines = append(lines, fmt.Sprintf("claim %s %s:%d backed by %s", m.id, m.file, m.line, r.backing))
		}
	}

	return lines
}

// parseWordList reads one entry per line; "#" starts a comment. An empty list
// is an error: a scan with no words would pass everything.
func parseWordList(text string) ([]string, error) {
	var words []string

	for _, line := range strings.Split(text, "\n") {
		entry := strings.Join(strings.Fields(strings.ToLower(line)), " ")
		if entry != "" && !strings.HasPrefix(entry, "#") {
			words = append(words, entry)
		}
	}

	if len(words) == 0 {
		return nil, errNoWords
	}

	return words, nil
}

// readFile reads a repository-relative path. The path is opened through
// os.Root, so neither ".." nor a symbolic link leads out of the repository.
func readFile(root, path string) (string, error) {
	dir, err := os.OpenRoot(root)
	if err != nil {
		return "", fmt.Errorf("open the root: %w", err)
	}

	defer func() { _ = dir.Close() }()

	file, err := dir.Open(filepath.FromSlash(path))
	if err != nil {
		return "", fmt.Errorf("open: %w", err)
	}

	defer func() { _ = file.Close() }()

	content, err := io.ReadAll(io.LimitReader(file, maxFileSize+1))
	if err != nil {
		return "", fmt.Errorf("read: %w", err)
	}

	if len(content) > maxFileSize {
		return "", fmt.Errorf("larger than %d bytes", maxFileSize)
	}

	return string(content), nil
}

// readDir lists a repository-relative directory, confined like readFile. A
// directory it cannot list has no entries.
func readDir(root, path string) []fs.DirEntry {
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil
	}

	defer func() { _ = dir.Close() }()

	entries, err := fs.ReadDir(dir.FS(), path)
	if err != nil {
		return nil
	}

	return entries
}
