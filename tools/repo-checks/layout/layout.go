// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package layout

import (
	"context"
	_ "embed" // The manifest is data, embedded so that the check has one input.
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

//go:embed manifest.txt
var manifest string

// Manifest returns the directories that the repository layout requires, one per line in manifest.txt ("#" starts a comment line).
func Manifest() []string {
	var dirs []string

	for _, line := range strings.Split(manifest, "\n") {
		entry := strings.TrimSpace(line)
		if entry == "" || strings.HasPrefix(entry, "#") {
			continue
		}

		dirs = append(dirs, entry)
	}

	return dirs
}

// Check returns one message per violation, sorted. files are repository
// paths with forward slashes.
func Check(required, files []string) []string {
	byDir := make(map[string][]string)
	for _, name := range files {
		byDir[path.Dir(name)] = append(byDir[path.Dir(name)], path.Base(name))
	}

	var problems []string

	for _, dir := range required {
		if !contains(byDir[dir], "README.md") {
			problems = append(problems, dir+": required by the layout manifest, but it has no README.md")
		}
	}

	for dir, names := range byDir {
		problems = append(problems, checkPackage(dir, names)...)
	}

	sort.Strings(problems)

	return problems
}

func checkPackage(dir string, names []string) []string {
	if strings.Contains("/"+dir+"/", "/testdata/") {
		return nil
	}

	var source, tests int

	for _, name := range names {
		switch {
		case !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, ".gen.go"):
		case strings.HasSuffix(name, "_test.go"):
			tests++
		default:
			source++
		}
	}

	if source == 0 {
		return nil
	}

	var problems []string

	if !contains(names, "doc.go") {
		problems = append(problems, dir+": Go package without doc.go")
	}

	if tests == 0 {
		problems = append(problems, dir+": Go package without a test")
	}

	return problems
}

func contains(names []string, want string) bool {
	for _, name := range names {
		if name == want {
			return true
		}
	}

	return false
}

// The two licence classes of ADR 0010. Every path of this repository is
// Apache-2.0; a row that states the proprietary class names the wrong licence.
const (
	licenceApache      = "Apache-2.0"
	licenceProprietary = "proprietary"
)

// maxReadme bounds the bytes read from one README.md.
const maxReadme = 64 << 10

const licenceSource = " (ADR 0010)"

// expectedLicence returns the licence that ADR 0010 gives a directory, by its
// top-level path element. The whole module is Apache-2.0 (ADR 0010, point 1);
// the repository map of the root README states it for each path listed here,
// and a test compares the two. ok is false for a path that no class covers,
// which is a problem, never a pass.
func expectedLicence(dir string) (licence string, ok bool) {
	top, _, _ := strings.Cut(dir, "/")

	switch top {
	case "bench", "cmd", "integrations", "internal", "pkg", "policies", "rules", "schemas", "testdata", "tools":
		return licenceApache, true
	default:
		return "", false
	}
}

// CheckLicences returns one message per required directory whose README.md
// has no licence row, more than one, or one that does not name the licence of
// its path, sorted. fsys is rooted at the repository root.
//
// A row names a licence as classify decides: exactly one class stated in a
// clause without a negation; a row that states none or both names no known
// licence. docs/ is left out: ADR 0010 gives it no licence (an open
// project question).
func CheckLicences(required []string, fsys fs.FS) []string {
	var problems []string

	for _, dir := range required {
		if dir == "docs" {
			continue
		}

		if problem := checkLicence(dir, fsys); problem != "" {
			problems = append(problems, problem)
		}
	}

	sort.Strings(problems)

	return problems
}

func checkLicence(dir string, fsys fs.FS) string {
	want, ok := expectedLicence(dir)
	if !ok {
		return dir + ": no licence is assigned to this path in the layout check" + licenceSource
	}

	text, err := readBounded(fsys, dir+"/README.md")

	switch {
	case errors.Is(err, errSymlink):
		return dir + ": README.md is a symbolic link; expected a regular file with a licence row naming " + want + licenceSource
	case errors.Is(err, errTooLarge):
		return fmt.Sprintf("%s: README.md is larger than %d bytes; expected a licence row naming %s%s", dir, maxReadme, want, licenceSource)
	case err != nil:
		return dir + ": README.md cannot be read; expected a licence row naming " + want + licenceSource
	}

	rows := licenceRows(text)

	switch {
	case len(rows) == 0:
		return dir + ": README.md has no licence row; expected " + want + licenceSource
	case len(rows) > 1:
		return dir + ": README.md has more than one licence row; expected one naming " + want + licenceSource
	case classify(rows[0]) != want:
		return dir + ": README.md licence row does not name " + want + ", the licence of this path" + licenceSource
	default:
		return ""
	}
}

var (
	errTooLarge = errors.New("file too large")
	errSymlink  = errors.New("symbolic link")
)

// readBounded reads at most maxReadme bytes of name. A symbolic link is
// refused, not followed, when fsys can tell one (os.DirFS and fstest.MapFS
// can), so a README cannot borrow a row from elsewhere.
func readBounded(fsys fs.FS, name string) (string, error) {
	if lfs, ok := fsys.(fs.ReadLinkFS); ok {
		info, err := lfs.Lstat(name)
		if err != nil {
			return "", fmt.Errorf("lstat: %w", err)
		}

		if info.Mode()&fs.ModeSymlink != 0 {
			return "", errSymlink
		}
	}

	f, err := fsys.Open(name)
	if err != nil {
		return "", fmt.Errorf("open: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxReadme+1))
	if closeErr := f.Close(); err == nil && closeErr != nil {
		err = closeErr
	}

	if err != nil {
		return "", fmt.Errorf("read: %w", err)
	}

	if len(data) > maxReadme {
		return "", errTooLarge
	}

	return string(data), nil
}

// licenceRows returns the value cells of the table rows whose first cell is
// "Licence" or "Module and licence" (bold allowed), among the lines that a
// reader of the README sees.
func licenceRows(text string) []string {
	var rows []string

	for _, line := range visibleLines(text) {
		cells := strings.Split(strings.TrimSpace(line), "|")
		if len(cells) < 4 || cells[0] != "" {
			continue
		}

		key := strings.TrimSpace(strings.ReplaceAll(cells[1], "**", ""))
		if key == "Licence" || key == "Module and licence" {
			rows = append(rows, strings.Join(cells[2:len(cells)-1], "|"))
		}
	}

	return rows
}

// visibleLines returns the lines of text that are neither code nor comment:
// not in a fenced block (``` or ~~~), not indented as code, and without HTML
// comments. A line that starts with a comment, or on which a comment of an
// earlier line ends, is left out as a whole, as Markdown renders it. Only a
// bare marker at least as long as the opening one closes a fence; an unclosed
// fence or comment runs to the end.
func visibleLines(text string) []string {
	var (
		lines   []string
		fence   string
		comment bool
	)

	for _, line := range strings.Split(text, "\n") {
		marker := fenceMarker(line)

		switch {
		case fence != "":
			if marker == strings.TrimSpace(line) && strings.HasPrefix(marker, fence) {
				fence = ""
			}
		case comment:
			if _, rest, closed := strings.Cut(line, "-->"); closed {
				_, comment = cutComments(rest)
			}
		case indentedCode(line):
		case marker != "":
			fence = marker
		default:
			var shown string

			shown, comment = cutComments(line)
			if !strings.HasPrefix(strings.TrimSpace(line), "<!--") {
				lines = append(lines, shown)
			}
		}
	}

	return lines
}

// cutComments returns line without its HTML comments; open reports that the
// last one does not end on this line.
func cutComments(line string) (shown string, open bool) {
	for {
		before, after, found := strings.Cut(line, "<!--")
		shown += before

		if !found {
			return shown, false
		}

		if _, line, found = strings.Cut(after, "-->"); !found {
			return shown, true
		}
	}
}

// indentedCode reports whether line is indented by a tab or by four or more
// spaces, which makes it code in Markdown.
func indentedCode(line string) bool {
	indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]

	return len(indent) >= 4 || strings.Contains(indent, "\t")
}

// fenceMarker returns the run of three or more backticks or tildes that line
// starts with, or "" if there is none or the line is indented as code.
func fenceMarker(line string) string {
	if indentedCode(line) {
		return ""
	}

	trimmed := strings.TrimSpace(line)

	for _, char := range []string{"`", "~"} {
		run := len(trimmed) - len(strings.TrimLeft(trimmed, char))
		if run >= 3 {
			return trimmed[:run]
		}
	}

	return ""
}

// clauseSep splits a licence value into clauses: at ";", ",", "(", ")", an
// em dash, and a full stop that ends a sentence (not the one in "2.0").
var clauseSep = regexp.MustCompile(`[;,()—]|\.(\s|$)`)

// classify returns the one licence class that value states, or "" if it
// states none or both. A clause states a class if it contains the class's
// token and no negator; a negated clause states nothing. "Apache-2.0" counts
// only in this spelling, the SPDX identifier; "proprietary" in any case.
func classify(value string) string {
	stated := map[string]bool{}

	for _, clause := range clauseSep.Split(strings.ReplaceAll(value, "**", ""), -1) {
		lower := strings.ToLower(clause)
		if negated(lower) {
			continue
		}

		if strings.Contains(clause, licenceApache) {
			stated[licenceApache] = true
		}

		if strings.Contains(lower, licenceProprietary) {
			stated[licenceProprietary] = true
		}
	}

	switch {
	case stated[licenceApache] && !stated[licenceProprietary]:
		return licenceApache
	case stated[licenceProprietary] && !stated[licenceApache]:
		return licenceProprietary
	default:
		return ""
	}
}

// negated reports whether clause holds a word that cancels the licence named
// in it ("not Apache-2.0", "non-proprietary", "no longer proprietary",
// "Apache-2.0 does not apply", "formerly proprietary").
func negated(clause string) bool {
	words := strings.FieldsFunc(clause, func(r rune) bool {
		return (r < 'a' || r > 'z') && r != '\''
	})

	return slices.ContainsFunc(words, isNegator)
}

func isNegator(word string) bool {
	switch word {
	case "not", "no", "non", "never", "nor", "without", "except", "formerly", "previously",
		"isn't", "doesn't", "aren't", "wasn't":
		return true
	default:
		return false
	}
}

// Run checks the tree given by files (repository paths) and fsys (rooted at
// the repository root), prints the problems and a summary to stdout, and
// returns the exit code.
func Run(required, files []string, fsys fs.FS, stdout io.Writer) int {
	out := kit.NewPrinter(stdout)

	problems := append(Check(required, files), CheckLicences(required, fsys)...)
	sort.Strings(problems)

	for _, problem := range problems {
		out.Printf("%s\n", problem)
	}

	out.Printf("layout: %d required directories, %d files, %d problems\n", len(required), len(files), len(problems))

	switch {
	case out.Err() != nil:
		return kit.ExitInternal
	case len(problems) > 0:
		return kit.ExitViolation
	default:
		return kit.ExitClean
	}
}

// Main runs the check and returns its exit code.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	errOut := kit.NewPrinter(stderr)

	flags := flag.NewFlagSet("layout", flag.ContinueOnError)
	flags.SetOutput(stderr)

	root := flags.String("root", ".", "repository root")
	if err := flags.Parse(args); err != nil {
		return kit.ExitCannotRun
	}

	required := Manifest()
	if len(required) == 0 {
		errOut.Printf("layout: the manifest is empty: the check did not run\n")

		return kit.ExitCannotRun
	}

	files, err := kit.Files(ctx, *root)
	if err != nil {
		errOut.Printf("layout: %v\n", err)

		return kit.ExitCannotRun
	}

	code := Run(required, files, os.DirFS(*root), stdout)
	if errOut.Err() != nil {
		return kit.ExitInternal
	}

	return code
}
