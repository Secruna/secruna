// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import "fmt"

// ProgramNone is the program token of a segment that has assignments or
// redirections but no command word (guard-classification §6.2).
const ProgramNone = "<none>"

// Limits of guard-classification §6.9 that Parse enforces. Exceeding one
// returns a *LimitError and no segment. MaxWords is not among them: it bounds
// the matching of words, so Unwrap and the classifiers enforce it.
const (
	MaxInputBytes = 65536 // §6.1 (1)
	MaxDepth      = 3     // nesting of substitutions and subshells
	MaxSegments   = 256
	// MaxNesting bounds the nesting of every construct (brackets, blocks,
	// if/loop/case bodies, expansions, arithmetic, test groups). It is a
	// parser-bomb bound of NFR-1.3, not a §6.9 value.
	MaxNesting = 32
)

// Names of the limits, as carried in LimitError.Limit.
const (
	LimitInputBytes = "input_bytes"
	LimitDepth      = "depth"
	LimitSegments   = "segments"
	LimitNesting    = "nesting"
)

// Parsed is the result of Parse: the segments of a command line in source
// order. Segments is nil whenever Parse returns an error.
type Parsed struct {
	Segments []Segment
}

// Segment is one simple command or declaration (§6.2).
//
// Not represented: the let and time keywords are no segment (the walk visits
// their operands, so a substitution in a let expression and the timed command
// are segments), an append assignment NAME+=value has no append flag, and an
// array value NAME=(…) is kept as source text. $'…' text is decoded except in
// the program word and where it holds an escape that shells or locales read
// differently (\c, NUL, a byte or character above 0x7f); it then keeps its
// source text.
type Segment struct {
	// Program is the first word after quote removal; ProgramNone when the
	// segment has no command word. A word with an expansion keeps the source
	// text of the expansion.
	Program string
	// Dynamic is true when the shell may run another program than Program
	// names: the program word holds a parameter expansion, a substitution,
	// $'…' or $"…" quoting, an extended glob, or unquoted brace, glob or
	// leading tilde characters. Quoted text such as '$(id)' is not dynamic.
	Dynamic bool
	// Args are the words after the program, after quote removal.
	Args []string
	// Assigns are the NAME=value prefixes of the command.
	Assigns []Assign
	// Redirs are the redirections attached to the command.
	Redirs []Redir
	// Depth is the nesting depth: 0 at the top level, +1 inside each command
	// substitution, process substitution or subshell.
	Depth int
}

// Assign is one assignment NAME=value or NAME[index]=value.
type Assign struct {
	Name  string
	Index string // source text of the array index; empty without one
	Value string
}

// Redir is one redirection: an optional file descriptor, the operator and
// the target word after quote removal (for a here-document, the delimiter).
type Redir struct {
	Fd     string
	Op     string
	Target string
	// Body is the text of a here-document or here-string that holds no
	// expansion; empty for every other redirection.
	Body string
}

// LimitError reports that the input exceeded a limit. It never contains the
// input.
type LimitError struct {
	// Limit is LimitInputBytes, LimitDepth, LimitSegments or LimitNesting from
	// Parse; Unwrap adds LimitWords and LimitWrappers.
	Limit string
	Max   int
}

func (e *LimitError) Error() string {
	return fmt.Sprintf("classify: limit %s exceeded (max %d)", e.Limit, e.Max)
}

// SyntaxError reports that the input is not valid shell syntax. It carries
// only the position, never the input or the parser's message.
type SyntaxError struct {
	Line, Col uint
}

func (e *SyntaxError) Error() string {
	return fmt.Sprintf("classify: shell syntax error at line %d, column %d", e.Line, e.Col)
}

// ParserError reports an unexpected parser or tree-processing panic. It never
// includes the panic value or input; callers must treat the input as unassessed.
type ParserError struct{}

func (e *ParserError) Error() string { return "classify: shell parser failed" }
