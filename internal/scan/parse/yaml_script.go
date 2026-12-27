// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import "strings"

// The source lines of shell text in a YAML string (scan-engine §3.1). The
// yaml library gives the position of a node only, which is that of its tag or
// anchor when it has one; the lines of a multi-line scalar are found in the
// source text.

// yamlSource is the text of a YAML file with LF line breaks and no BOM.
type yamlSource struct {
	lines []string
}

func newYAMLSource(text string) yamlSource {
	return yamlSource{lines: strings.Split(text, "\n")}
}

// script returns the script of a YAML string. Each line of the decoded text
// has the source line on which it starts. When the text cannot be followed in
// the source (a line break written as \x0a, or a Unicode line break), a
// literal or folded scalar counts one line per line from its indicator and any
// other scalar is on its first line; no line lies beyond the end of the file.
func (y yamlSource) script(v *YAMLValue) Script {
	line, rest := y.content(v.Pos)
	s := NewScript(v.Text, line, false)
	if v.blockScalar {
		s = NewScript(v.Text, line+1, true)
	}
	var nums []int
	switch {
	case !v.blockScalar:
		nums = y.flowLines(line, rest, len(s.Lines))
	case strings.HasPrefix(rest, ">"):
		nums = y.foldedLines(line+1, strings.Split(s.Text, "\n"))
	}
	if nums != nil {
		s.Lines = nums
	}
	for i := range s.Lines {
		s.Lines[i] = min(s.Lines[i], len(y.lines))
	}
	return s
}

// content returns the line on which the scalar at pos begins after its tag
// and anchor, and the rest of that line. Blank and comment lines may stand
// between them.
func (y yamlSource) content(pos YAMLPos) (int, string) {
	if pos.Line < 1 || pos.Line > len(y.lines) {
		return pos.Line, ""
	}
	first := []rune(y.lines[pos.Line-1])
	rest := string(first[min(max(pos.Column-1, 0), len(first)):])
	for line := pos.Line; ; rest = y.lines[line-1] {
		rest = strings.TrimLeft(rest, " \t")
		for rest != "" && (rest[0] == '&' || rest[0] == '!') {
			end := strings.IndexAny(rest, " \t")
			if end < 0 {
				end = len(rest)
			}
			rest = strings.TrimLeft(rest[end:], " \t")
		}
		if rest != "" && rest[0] != '#' {
			return line, rest
		}
		if line == len(y.lines) {
			return pos.Line, ""
		}
		line++
	}
}

// foldedLines returns the source line of each line of the decoded text of a
// folded scalar whose content starts at line first. A decoded line that is not
// blank is one or more whole source lines joined with blanks. It returns nil
// when the source does not match.
func (y yamlSource) foldedLines(first int, text []string) []int {
	nums := make([]int, len(text))
	line := first
	for i, rest := range text {
		nums[i] = line
		for started := false; ; started = true {
			if rest = strings.Trim(rest, " \t"); rest == "" {
				break
			}
			for line <= len(y.lines) && strings.Trim(y.lines[line-1], " \t") == "" {
				line++
			}
			if line > len(y.lines) {
				return nil
			}
			part := strings.Trim(y.lines[line-1], " \t")
			if !strings.HasPrefix(rest, part) {
				return nil
			}
			if !started {
				nums[i] = line
			}
			rest = rest[len(part):]
			line++
		}
	}
	return nums
}

// flowLines returns the source line of each of the n lines of the decoded text
// of a plain or quoted scalar that starts with rest on the given line. One
// source line break is a space, each further one a line break of the text; a
// double-quoted scalar also has \n. It returns nil when the line breaks of the
// source and of the text do not agree.
func (y yamlSource) flowLines(line int, rest string, n int) []int {
	nums := []int{line}
	if n == 1 {
		return nums
	}
	var quote byte
	if rest != "" && (rest[0] == '"' || rest[0] == '\'') {
		quote, rest = rest[0], rest[1:]
	}
	for {
		if strings.ContainsAny(rest, yamlOnlyBreaks) {
			return nil
		}
		breaks, closed := quotedLine(rest, quote)
		for range breaks {
			nums = append(nums, line)
		}
		if closed {
			if len(nums) != n {
				return nil
			}
			return nums
		}
		for line++; line <= len(y.lines) && strings.Trim(y.lines[line-1], " \t") == ""; line++ {
			nums = append(nums, line+1)
		}
		if quote == 0 && len(nums) >= n {
			return nums[:n]
		}
		if line > len(y.lines) {
			return nil
		}
		rest = y.lines[line-1]
	}
}

// quotedLine counts the \n codes in one source line of a quoted scalar and
// reports whether the closing quote is on it. A plain scalar has neither.
func quotedLine(s string, quote byte) (breaks int, closed bool) {
	for i := 0; quote != 0 && i < len(s); i++ {
		switch {
		case s[i] == '\\' && quote == '"':
			i++
			if i < len(s) && s[i] == 'n' {
				breaks++
			}
		case s[i] == quote && quote == '\'' && i+1 < len(s) && s[i+1] == quote:
			i++
		case s[i] == quote:
			return breaks, true
		}
	}
	return breaks, false
}
