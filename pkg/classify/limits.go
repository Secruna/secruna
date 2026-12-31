// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// MaxWords is the number of words (programs and arguments, over all
// segments) that ClassifyCommand matches; the rest is not matched and is
// unknown (guard-classification §6.9).
const MaxWords = 4096

// LimitWords is the name of MaxWords in Result.Limits.
const LimitWords = "words"

// How ClassifyCommand answers the rows of §6.1 and §6.9, where Parse returns
// a *LimitError and no segment:
//
//   - input over MaxInputBytes: the first MaxInputBytes bytes are classified,
//     Result.Truncated is set, and the result is at least unknown + indirection.
//     When these bytes do not parse, the part that can be read still counts
//     (rejected), so that padding does not hide a stricter command before it;
//   - syntax error: the whole command is unknown + indirection with
//     Result.ParseError and no segment; Result.Hosts has the hosts of the URL
//     literals in the raw text. In a shell body it is the same for that body,
//     without Result.ParseError;
//   - nesting deeper than MaxDepth: the part below is not matched and is
//     unknown + indirection; the parts above are matched;
//   - more than MaxSegments segments: the rest is unknown + indirection;
//   - more than MaxWords words: the rest is not matched and is unknown;
//   - more than MaxNesting nested constructs (the parser-bomb bound of
//     Parse): the text is not parsed and is unknown + indirection.

// truncate cuts command to MaxInputBytes (§6.1 (1)).
func truncate(command string) (string, bool) {
	if len(command) <= MaxInputBytes {
		return command, false
	}
	return command[:MaxInputBytes], true
}

// rejected is the verdict of a text that does not parse: unknown + indirection.
// In a truncated command the syntax error can come from the cut, which leaves
// a quote, a substitution or a block open; there the parser closes what is
// open and the statements it can read are classified too. They can only raise
// the verdict. A statement with another error is not matched.
func (c *classifier) rejected(text string, depth int) verdict {
	v := failClosed()
	if !c.truncated {
		return v
	}
	p := syntax.NewParser(syntax.Variant(syntax.LangBash), syntax.KeepComments(false), syntax.RecoverErrors(MaxNesting))
	f := &syntax.File{}
	for s, err := range p.StmtsSeq(strings.NewReader(text)) {
		// No break: the iterator yields the parser's error once more at the end.
		if err == nil {
			f.Stmts = append(f.Stmts, s)
		}
	}
	syntax.Walk(f, func(n syntax.Node) bool {
		// The parser drops the text of a single quote that it closes itself.
		if q, ok := n.(*syntax.SglQuoted); ok && q.Right.IsRecovered() {
			q.Value = strings.TrimPrefix(text[q.Left.Offset():], "$")[1:]
		}
		return true
	})
	if treeTooDeep(f) {
		v.merge(c.limit(LimitNesting))
		return v
	}
	v.merge(c.shellList(f.Stmts, depth))
	return v
}

// operatorAtEnd is the syntax error of a text that pipeAtEnd accepts: its
// position is the operator at the end, which needs a command after it.
func operatorAtEnd(text string) error {
	pos := &SyntaxError{Line: 1, Col: 1}
	for _, b := range []byte(strings.TrimRight(strings.TrimRight(text, " \t\n"), "|&")) {
		if pos.Col++; b == '\n' {
			pos.Line, pos.Col = pos.Line+1, 1
		}
	}
	return pos
}

// failClosed is the verdict of what is not matched: unknown + indirection.
func failClosed() verdict {
	return verdict{class: ClassUnknown, tags: []string{TagIndirection}}
}

// limit records that the limit name was exceeded and returns the verdict of
// the part that is therefore not matched.
func (c *classifier) limit(name string) verdict {
	c.limits = append(c.limits, name)
	return failClosed()
}
