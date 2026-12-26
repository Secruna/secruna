// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package changelog

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

const (
	maxSize    = 1 << 20
	unreleased = "## [Unreleased]"
	dateForm   = "2006-01-02"
	semver     = `(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)`
)

var (
	versionOnly = regexp.MustCompile(`^` + semver + `$`)
	released    = regexp.MustCompile(`^## \[(` + semver + `)\] - ([0-9]{4}-[0-9]{2}-[0-9]{2})$`)
	linkDef     = regexp.MustCompile(`^\[([^\]]+)\]: (\S+)$`)
	// strayHeading is a level-2 heading in Markdown that the parser would read as text.
	strayHeading = regexp.MustCompile(`^( {1,3}##([ \t]|$)|##(\t|$))`)
	// comment starts an HTML comment, whose content the published notes would hide.
	comment = regexp.MustCompile(`^ {0,3}(-[ \t]+)?<!--`)
	// Unreleased links to a comparison with HEAD or the initial branch history.
	unreleasedLink = regexp.MustCompile(`^(https://\S+?)/(compare/\S+\.\.\.HEAD|commits/\S+)$`)
)

// section is one level-2 section; for "Unreleased", version and date are empty.
type section struct {
	version, date string
	heading, end  int // line of the heading; first line after the body
	entries       int
}

type parsed struct {
	lines    []string
	sections []section // sections[0] is "Unreleased" when the format holds
	links    map[string]int
	problems []string
}

func parse(data []byte) parsed {
	p := parsed{links: map[string]int{}}
	if len(data) > maxSize {
		p.problems = append(p.problems, fmt.Sprintf("the file exceeds %d bytes", maxSize))
		return p
	}
	p.lines = strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	linksFrom := len(p.lines)
	var fence string
	textAfterLinks := false
	for i, line := range p.lines {
		fenced := fencedLine(line, &fence)
		match := linkDef.FindStringSubmatch(line)
		if i > linksFrom && !textAfterLinks && strings.TrimSpace(line) != "" && (fenced || match == nil) {
			textAfterLinks = true
			p.problems = append(p.problems, fmt.Sprintf("line %d: text after the first link definition (line %d); link definitions belong at the bottom", i+1, linksFrom+1))
		}
		if fenced {
			continue
		}
		if comment.MatchString(line) {
			p.problems = append(p.problems, fmt.Sprintf("line %d: a line starts an HTML comment; its content would count but not be shown", i+1))
		}
		if strayHeading.MatchString(line) {
			p.problems = append(p.problems, fmt.Sprintf(`line %d: a level-2 heading must start with "## " in the first column`, i+1))
		}
		if match != nil {
			if linksFrom == len(p.lines) {
				linksFrom = i
			}
			p.links[match[1]] = i
			continue
		}
		if !strings.HasPrefix(line, "## ") {
			if len(p.sections) > 0 && i < linksFrom && strings.HasPrefix(line, "- ") && strings.TrimSpace(line[2:]) != "" {
				p.sections[len(p.sections)-1].entries++
			}
			continue
		}
		if len(p.sections) > 0 {
			p.sections[len(p.sections)-1].end = i
		}
		s := section{heading: i}
		switch match := released.FindStringSubmatch(line); {
		case line == unreleased && len(p.sections) == 0:
		case match != nil:
			s.version, s.date = match[1], match[5]
		default:
			p.problems = append(p.problems, fmt.Sprintf(`line %d: %q is neither the first heading %q nor "## [X.Y.Z] - YYYY-MM-DD"`, i+1, line, unreleased))
		}
		p.sections = append(p.sections, s)
	}
	if fence != "" {
		p.problems = append(p.problems, "unterminated code fence")
	}
	if len(p.sections) == 0 || p.lines[p.sections[0].heading] != unreleased {
		p.problems = append(p.problems, fmt.Sprintf("the first level-2 heading is not %q", unreleased))
		return p
	}
	p.sections[len(p.sections)-1].end = linksFrom
	p.checkOrder()
	return p
}

// fencedLine excludes fence delimiters and their contents from structural parsing.
func fencedLine(line string, fence *string) bool {
	text := strings.TrimLeft(line, " ")
	if len(line)-len(text) > 3 {
		return *fence != ""
	}
	if *fence != "" {
		if strings.HasPrefix(text, *fence) && strings.TrimSpace(strings.TrimLeft(text, (*fence)[:1])) == "" {
			*fence = ""
		}
		return true
	}
	if strings.HasPrefix(text, "```") || strings.HasPrefix(text, "~~~") {
		n := len(text) - len(strings.TrimLeft(text, text[:1]))
		if text[0] == '`' && strings.Contains(text[n:], "`") {
			return false
		}
		*fence = text[:n]
		return true
	}
	return false
}

// checkOrder validates dates, descending versions, entries and links.
func (p *parsed) checkOrder() {
	if _, ok := p.links["Unreleased"]; !ok {
		p.problems = append(p.problems, `no link definition "[Unreleased]: …" at the bottom`)
	}
	var previous *section
	for i := 1; i < len(p.sections); i++ {
		s := &p.sections[i]
		if s.version == "" {
			continue
		}
		if _, err := time.Parse(dateForm, s.date); err != nil {
			p.problems = append(p.problems, fmt.Sprintf("line %d: [%s] has an impossible date %q", s.heading+1, s.version, s.date))
		}
		if s.entries == 0 {
			p.problems = append(p.problems, fmt.Sprintf("line %d: [%s] has no entry", s.heading+1, s.version))
		}
		if _, ok := p.links[s.version]; !ok {
			p.problems = append(p.problems, fmt.Sprintf("no link definition \"[%s]: …\" at the bottom", s.version))
		}
		if previous != nil {
			if compare(s.version, previous.version) >= 0 {
				p.problems = append(p.problems, fmt.Sprintf("line %d: [%s] follows [%s]; versions must be strictly descending", s.heading+1, s.version, previous.version))
			}
			if s.date > previous.date {
				p.problems = append(p.problems, fmt.Sprintf("line %d: the date of [%s] is after the date of [%s]", s.heading+1, s.version, previous.version))
			}
		}
		previous = s
	}
}

// compare orders two X.Y.Z versions numerically.
func compare(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := range 3 {
		x, _ := strconv.Atoi(as[i])
		y, _ := strconv.Atoi(bs[i])
		if order := cmp.Compare(x, y); order != 0 {
			return order
		}
	}
	return 0
}

// Check validates the format and requires a dated, nonempty section for tag,
// when supplied. A prerelease tag uses the section of its base version.
func Check(data []byte, prefix, tag string) []string {
	p := parse(data)
	if tag == "" {
		return p.problems
	}
	form := regexp.MustCompile(`^` + regexp.QuoteMeta(prefix) + `(` + semver + `)(-[0-9A-Za-z.-]+)?$`)
	match := form.FindStringSubmatch(tag)
	if match == nil || prefix == "" {
		return append(p.problems, fmt.Sprintf("tag %q is not %sX.Y.Z or %sX.Y.Z-<pre-release>", tag, prefix, prefix))
	}
	if !slices.ContainsFunc(p.sections, func(s section) bool { return s.version == match[1] }) {
		return append(p.problems, fmt.Sprintf(`no dated section "## [%s] - YYYY-MM-DD" for tag %s: run the changelog cut before tagging`, match[1], tag))
	}
	return p.problems
}

// Cut moves nonempty Unreleased entries, with any text above them, into a dated
// section and updates compare links. It refuses invalid input, non-increasing versions and decreasing dates.
func Cut(data []byte, prefix, version, date string) ([]byte, error) {
	if !versionOnly.MatchString(version) {
		return nil, fmt.Errorf("version %q is not X.Y.Z", version)
	}
	if _, err := time.Parse(dateForm, date); err != nil {
		return nil, fmt.Errorf("date %q is not YYYY-MM-DD", date)
	}
	p := parse(data)
	if len(p.problems) != 0 {
		return nil, fmt.Errorf("the changelog has problems: %s", strings.Join(p.problems, "; "))
	}
	previous := ""
	if len(p.sections) > 1 {
		previous = p.sections[1].version
		if compare(version, previous) <= 0 {
			return nil, fmt.Errorf("version %s is not above the newest release %s", version, previous)
		}
		if date < p.sections[1].date {
			return nil, fmt.Errorf("date %s is before the date of [%s]", date, previous)
		}
	}
	head := p.sections[0]
	if head.entries == 0 {
		return nil, errors.New(`"Unreleased" has no entry to release`)
	}
	link := linkDef.FindStringSubmatch(p.lines[p.links["Unreleased"]])[2]
	base := unreleasedLink.FindStringSubmatch(link)
	if base == nil {
		return nil, fmt.Errorf("the link of [Unreleased] %q is neither …/compare/<tag>...HEAD nor …/commits/<branch>", link)
	}
	released := base[1] + "/releases/tag/" + prefix + version
	if previous != "" {
		released = base[1] + "/compare/" + prefix + previous + "..." + prefix + version
	}
	body := p.lines[head.heading+1 : head.end]
	for len(body) > 0 && strings.TrimSpace(body[0]) == "" {
		body = body[1:]
	}
	for len(body) > 0 && strings.TrimSpace(body[len(body)-1]) == "" {
		body = body[:len(body)-1]
	}
	out := slices.Clone(p.lines[:head.heading+1])
	out = append(out, "", "## ["+version+"] - "+date, "")
	// head.end is the next heading or the first link definition, never blank.
	out = append(out, body...)
	out = append(out, "")
	for i := head.end; i < len(p.lines); i++ {
		if i == p.links["Unreleased"] {
			out = append(out, "[Unreleased]: "+base[1]+"/compare/"+prefix+version+"...HEAD", "["+version+"]: "+released)
			continue
		}
		out = append(out, p.lines[i])
	}
	return []byte(strings.Join(out, "\n") + "\n"), nil
}

// Main checks or cuts a changelog. Exit codes: 0 success, 1 violation, 2 cannot run.
func Main(_ context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("changelog", flag.ContinueOnError)
	flags.SetOutput(stderr)
	file := flags.String("file", "CHANGELOG.md", "the changelog")
	prefix := flags.String("prefix", "v", "the tag prefix of the module whose changelog this is")
	tag := flags.String("tag", "", "refuse unless the changelog has the dated section of this tag")
	cut := flags.String("cut", "", "move Unreleased into the section of this version X.Y.Z")
	date := flags.String("date", "", "the date of the cut, YYYY-MM-DD (the caller's clock, not this check's)")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *prefix == "" || (*cut != "" && (*date == "" || *tag != "")) {
		_, _ = fmt.Fprintln(stderr, "usage: changelog [-file F] [-prefix v] [-tag TAG] | [-file F] [-prefix v] -cut X.Y.Z -date YYYY-MM-DD")
		return kit.ExitCannotRun
	}
	data, err := readLimited(*file)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "changelog: %v\n", err)
		return kit.ExitCannotRun
	}
	if *cut != "" {
		out, err := Cut(data, *prefix, *cut, *date)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "changelog: %s: %v\n", *file, err)
			return kit.ExitViolation
		}
		// The file exists, so WriteFile keeps its mode; 0o600 applies to no file.
		if err := os.WriteFile(*file, out, 0o600); err != nil {
			_, _ = fmt.Fprintf(stderr, "changelog: %v\n", err)
			return kit.ExitCannotRun
		}
		_, _ = fmt.Fprintf(stdout, "changelog: %s: Unreleased moved into [%s] - %s\n", *file, *cut, *date)
		return kit.ExitClean
	}
	if problems := Check(data, *prefix, *tag); len(problems) != 0 {
		for _, problem := range problems {
			_, _ = fmt.Fprintf(stderr, "changelog: %s: %s\n", *file, problem)
		}
		return kit.ExitViolation
	}
	if *tag != "" {
		_, _ = fmt.Fprintf(stdout, "changelog: %s has the dated section of %s\n", *file, *tag)
	} else {
		_, _ = fmt.Fprintf(stdout, "changelog: %s: format ok\n", *file)
	}
	return kit.ExitClean
}

func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read the changelog: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("read the changelog: %w", err)
	}
	return data, nil
}
