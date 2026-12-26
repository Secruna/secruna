// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// totals counts the sections 1 to 6; section 7 is a list.
type totals struct {
	findings, historyOnly, inHead, notAssessed, listed int
}

func count(sections []*part) totals {
	var t totals
	for _, s := range sections {
		if s.failure != "" {
			t.notAssessed++
		}
		if s.listOnly {
			t.listed += len(s.findings)
			continue
		}
		t.findings += len(s.findings)
		for _, f := range s.findings {
			switch f.head {
			case notInHead:
				t.historyOnly++
			case inHead:
				t.inHead++
			}
		}
	}
	return t
}

// exitCode is 2 when a section was not assessed, else 1 on a finding.
func (t totals) exitCode() int {
	switch {
	case t.notAssessed > 0:
		return kit.ExitCannotRun
	case t.findings > 0:
		return kit.ExitViolation
	default:
		return kit.ExitClean
	}
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// status is the one-line result of a section. A failed section is never clean.
func (s *part) status() string {
	switch {
	case s.failure != "":
		return "NOT ASSESSED: " + cell(s.failure)
	case s.listOnly:
		return plural(len(s.findings), "file") + " listed (for review; the list does not change the exit code)"
	case len(s.findings) == 0:
		return "clean"
	default:
		return plural(len(s.findings), "finding")
	}
}

// cell makes a text safe for a table cell.
func cell(text string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '|' || r == '`' {
			return '?'
		}
		return r
	}, text)
}

// render writes the report. Its text depends only on the repository, the
// lists and the date.
func render(sections []*part, hist *history, rev string, now time.Time) string {
	var b strings.Builder
	t := count(sections)
	b.WriteString(`# Pre-public audit of the git history

Release checklist item 24 (design notes, private: sdl §6 and §2.4, SEC-132), written by tools/repo-checks/prepublic.
The report holds no list term, no matched text and no secret: a match is named by commit, path, line and the
ordinal of the list entry. Keep the file outside the repository.

`)
	fmt.Fprintf(&b, "- Date: %s (UTC)\n", now.UTC().Format("2006-01-02"))
	if hist != nil {
		fmt.Fprintf(&b, "- Revisions: %s, %s, the tips and all their ancestors back to the roots\n- Roots (%d): %s\n- Tips (%d): %s\n- HEAD: %s\n",
			cell(rev), plural(len(hist.commits), "commit"), len(hist.roots), strings.Join(hist.roots, ", "),
			len(hist.tips), strings.Join(hist.tips, ", "), hist.head)
	}
	fmt.Fprintf(&b, "- Result: %s in sections 1 to 6 (%d historical blobs or paths absent from HEAD, %d present in HEAD), %s not assessed, %s listed in section 7\n",
		plural(t.findings, "finding"), t.historyOnly, t.inHead, plural(t.notAssessed, "section"), plural(t.listed, "file"))
	b.WriteString(`
Columns. Commit: the oldest commit that holds the blob or the path. Line: 0 is the file or the path itself; in
commit metadata, lines 1 to 4 are the author and committer names and addresses and the message starts at line 5.
In HEAD: "no" means the exact blob or path is absent, not that the matched content is absent from other blobs.
"yes" means the blob or path is present. For secrets, a changed or absent blob is "unknown": a diff finding
cannot prove absence from HEAD. Audit the squashed tree before deciding it removes a finding.
A "?" replaces a character that would break the table.
`)
	for i, s := range sections {
		fmt.Fprintf(&b, "\n## %d. %s\n\nStatus: %s\n\nLooked at: %s.\n", i+1, s.title, s.status(), cell(s.looked))
		if len(s.findings) == 0 {
			continue
		}
		b.WriteString("\n| Commit | Path | Line | Finding | In HEAD |\n|---|---|---|---|---|\n")
		for _, f := range s.findings {
			fmt.Fprintf(&b, "| %s | %s | %d | %s | %s |\n", cell(f.commit), f.path, f.line, cell(f.what), f.head)
		}
	}
	return b.String()
}
