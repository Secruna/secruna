// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The lines parser of scan-engine §3.1: .env files,
// CODEOWNERS, .cursorignore, config.fish, PowerShell scripts and files the
// shell parser rejects are split into lines at LF, CRLF and CR, so that the
// three line endings give the same line numbers. A line longer than
// MaxLineBytes is cut and marked (line_too_long, §3.2) and the lines after it
// are still returned. Lines are addressed as line:<n>.

// Line is one line of a file. Empty lines are not kept, to bound the memory
// of a file of line breaks, but they count for the numbers of later lines.
type Line struct {
	// Number is the 1-based line of the file where the line starts.
	Number int
	// End is the last line of a line joined from continuation lines, and
	// Number otherwise.
	End int
	// Text is the line without its terminator. In a joined line one space
	// replaces each continuation backtick and the line break after it.
	Text string
	// Truncated is set when the line was longer than MaxLineBytes; Text is
	// then cut to at most MaxLineBytes at a rune boundary.
	Truncated bool
}

// Key returns the location key of the line, line:<n>.
func (l Line) Key() string { return "line:" + strconv.Itoa(l.Number) }

// LineDoc is the result of the lines parser.
type LineDoc struct {
	Lines []Line
}

// LinesFile reports whether the lines parser serves the file of the path by
// its name: .env*, CODEOWNERS, .cursorignore, config.fish and *.ps1. Files the
// shell parser rejects are handed to Lines by the caller.
func LinesFile(path string) bool {
	base := path[strings.LastIndexAny(path, `/\`)+1:]
	switch {
	case strings.HasPrefix(base, ".env"), base == "CODEOWNERS", base == ".cursorignore", base == "config.fish":
		return true
	default:
		return isPS1(base)
	}
}

func isPS1(path string) bool { return strings.HasSuffix(strings.ToLower(path), ".ps1") }

// Lines splits one file into lines. Backtick continuation lines are joined
// for .ps1 files, except in comments and strings. It returns the lines and line_too_long warnings, or no
// lines and exactly one diagnostic (file_too_large, parse_timeout). It runs
// under its own ParseWallTime budget (§3.2), so a caller's context needs no
// deadline; an earlier deadline of the caller still applies.
func Lines(ctx context.Context, in Input) (*LineDoc, []Diagnostic) {
	return linesWithin(ctx, in, context.WithTimeout)
}

// withTimeoutFunc builds the budget context; a test passes one that ends at
// once, so that the budget is seen to end without reading the clock.
type withTimeoutFunc = func(context.Context, time.Duration) (context.Context, context.CancelFunc)

// linesWithin is Lines with the budget context constructor as a parameter.
func linesWithin(ctx context.Context, in Input, withTimeout withTimeoutFunc) (*LineDoc, []Diagnostic) {
	ctx, cancel := parseBudget(ctx, withTimeout)
	defer cancel()
	at := Location{Unit: in.Unit, Path: in.Path}
	text, d, ok := lineInput(ctx, in)
	if !ok {
		return nil, []Diagnostic{d}
	}
	lines, diags, ok := splitLines(ctx, at, text, 1, isPS1(in.Path))
	if !ok {
		return nil, []Diagnostic{lineTimeout(at)}
	}
	return &LineDoc{Lines: lines}, diags
}

// lineInput checks the budget of ctx, which Lines and FrontMatter set to
// ParseWallTime, and the file-size limit of Prescan, and returns the file as
// text after the BOM.
func lineInput(ctx context.Context, in Input) (string, Diagnostic, bool) {
	at := Location{Unit: in.Unit, Path: in.Path}
	if ctx.Err() != nil {
		return "", lineTimeout(at), false
	}
	limit := int64(MaxFileBytes)
	if in.MaxFileBytes > 0 && in.MaxFileBytes < limit {
		limit = in.MaxFileBytes
	}
	if int64(len(in.Data)) > limit {
		return "", NewDiagnostic(CodeFileTooLarge, at, "file exceeds the size limit"), false
	}
	return strings.TrimPrefix(string(in.Data), "\xEF\xBB\xBF"), Diagnostic{}, true
}

func lineTimeout(at Location) Diagnostic {
	return NewDiagnostic(CodeParseTimeout, at, "parse wall-time budget exceeded")
}

// lineEnd returns the end of the line that starts at off and the start of
// the next one. LF, CRLF and a lone CR end a line.
func lineEnd(s string, off int) (end, next int) {
	i := strings.IndexAny(s[off:], "\r\n")
	if i < 0 {
		return len(s), len(s)
	}
	end = off + i
	next = end + 1
	if s[end] == '\r' && next < len(s) && s[next] == '\n' {
		next++
	}
	return end, next
}

// psMode is what the start of a PowerShell line belongs to. It is carried from
// line to line, because block comments and strings span lines.
type psMode int

const (
	psCode psMode = iota
	psBlockComment
	psSingle     // '...'
	psDouble     // "..."
	psHereSingle // @' to '@
	psHereDouble // @" to "@
)

// psQuote returns the string mode that r opens or closes, or psCode.
// PowerShell reads the curly quotes as the straight ones.
func psQuote(r rune) psMode {
	switch r {
	case '\'', '‘', '’', '‚', '‛':
		return psSingle
	case '"', '“', '”', '„':
		return psDouble
	default:
		return psCode
	}
}

// continues reads one physical line and reports whether it ends in a
// continuation backtick: one in code that no other backtick escapes. A
// backtick that ends a comment or a line inside a string continues nothing.
// It is not a full PowerShell lexer: subexpressions in strings, ${...} names
// and --% are read as plain text.
func (m *psMode) continues(text string) bool {
	if *m == psHereSingle || *m == psHereDouble {
		// Only a quote and "@" at the very start of a line end a here-string.
		r, n := utf8.DecodeRuneInString(text)
		if q := psQuote(r); q == psCode || q+psHereSingle-psSingle != *m || !strings.HasPrefix(text[n:], "@") {
			return false
		}
		text, *m = text[n+1:], psCode
	}
	token := true // the next character can start a token, so "#" a comment
	for i := 0; i < len(text); {
		r, n := utf8.DecodeRuneInString(text[i:])
		rest := text[i+n:]
		switch {
		case *m == psBlockComment:
			end := strings.Index(text[i:], "#>")
			if end < 0 {
				return false
			}
			n = end + len("#>")
			*m, token = psCode, true
		case r == '`' && *m != psSingle:
			if rest == "" {
				return *m == psCode
			}
			_, escaped := utf8.DecodeRuneInString(rest)
			n += escaped
			token = false
		case *m != psCode:
			if psQuote(r) == *m {
				*m, token = psCode, false
			}
		case r == '#' && token:
			return false
		case r == '<' && strings.HasPrefix(rest, "#"):
			n += len("#")
			*m = psBlockComment
		case psQuote(r) != psCode:
			*m = psQuote(r)
			if strings.HasSuffix(text[:i], "@") && strings.TrimSpace(rest) == "" {
				*m += psHereSingle - psSingle
				return false
			}
		default:
			token = unicode.IsSpace(r) || strings.ContainsRune("{}();,|&", r)
		}
		i += n
	}
	return false
}

// capped collects at most MaxLineBytes+1 bytes of a joined line, so that an
// overlong chain of continuation lines is detected without being copied.
type capped struct{ b []byte }

func (c *capped) add(s string) {
	if room := MaxLineBytes + 1 - len(c.b); len(s) > room {
		s = s[:room]
	}
	c.b = append(c.b, s...)
}

// cutLine cuts an overlong line to MaxLineBytes, backing off to a rune start.
func cutLine(text string) string {
	cut := MaxLineBytes
	for i := 0; i < utf8.UTFMax-1 && cut > 0 && !utf8.RuneStart(text[cut]); i++ {
		cut--
	}
	return text[:cut]
}

// splitLines splits s, whose first line is line first of the file. It
// returns ok=false when the parse budget ran out.
func splitLines(ctx context.Context, at Location, s string, first int, ps1 bool) ([]Line, []Diagnostic, bool) {
	var (
		lines []Line
		diags []Diagnostic
		ps    psMode
	)
	num, check := first, 0
	// expired reads the context once every budgetCheckBytes bytes.
	expired := func(off int) bool {
		if off < check {
			return false
		}
		check = off + budgetCheckBytes
		return ctx.Err() != nil
	}
	for off := 0; off < len(s); {
		if expired(off) {
			return nil, nil, false
		}
		start := num
		end, next := lineEnd(s, off)
		text := s[off:end]
		off = next
		if cont := ps1 && ps.continues(text); cont && off < len(s) {
			var c capped
			for cont && off < len(s) {
				if expired(off) {
					return nil, nil, false
				}
				c.add(text[:len(text)-1])
				c.add(" ")
				end, next = lineEnd(s, off)
				text = s[off:end]
				off = next
				num++
				cont = ps.continues(text)
			}
			c.add(text)
			text = string(c.b)
		}
		l := Line{Number: start, End: num, Text: text}
		num++
		if len(l.Text) > MaxLineBytes {
			l.Text, l.Truncated = cutLine(l.Text), true
			where := at
			where.Line = start
			diags = append(diags, NewDiagnostic(CodeLineTooLong, where, "line exceeds the length limit"))
		}
		if l.Text != "" {
			lines = append(lines, l)
		}
	}
	return lines, diags, true
}
