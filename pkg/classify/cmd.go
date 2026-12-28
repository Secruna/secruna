// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"slices"
	"strings"
)

// cmd /c "<body>" (guard-classification §6.10): the body is classified by
// the piece rule with the separators &, &&, ||, | and the cmd read list
// (splitPieces and pieceProgram with cmd set). The cmd segment is the
// interpreters row of §6.7: unknown + indirection, so the command is
// max(body, unknown) and always carries indirection. cmd is never a dialect
// of its own (§6.1 rule 2): it is reached from a segment of a POSIX command
// (posixCmdBodies) or from a piece of a PowerShell command (rowShell).

// cmdBody returns the body of cmd /c or cmd /k: the text after the option,
// joined with spaces, as cmd.exe reads its command line. The body may be
// attached to the option (/cdir) and the option to other switches (/d/c);
// //c is /c as a POSIX shell on Windows passes it. program is matched in any
// case, with or without .exe or a directory prefix.
func cmdBody(program string, args []string) (body string, ok bool) {
	if prog, row := pieceProgram(program, true); prog != "cmd" || row != rowShell {
		return "", false
	}
	for i, a := range args {
		if !strings.HasPrefix(a, "/") {
			continue
		}
		at := cmdOption(a)
		if at < 0 {
			continue
		}
		words := args[i+1:]
		if rest := a[at+2:]; rest != "" {
			words = append([]string{rest}, words...)
		}
		return strings.Join(words, " "), true
	}
	return "", false
}

// cmdOption returns the index of the first /c or /k in a, in any case, or -1.
// It compares bytes: strings.ToLower can change the length of a text that is
// not ASCII, and an index into its result is then not one into a.
func cmdOption(a string) int {
	for i := 0; i+1 < len(a); i++ {
		if a[i] == '/' && strings.IndexByte("cCkK", a[i+1]) >= 0 {
			return i
		}
	}
	return -1
}

// cmdRun classifies a cmd body at depth. cmd removes the first and the last
// quote of a body that begins with one, except around the name of a program
// file, and the shell that starts cmd may have escaped the quotes: such a body
// is classified as written and without the two quotes, both readings count
// and the pieces of both are segments.
func (d *dialectRun) cmdRun(body string, depth int) verdict {
	v := d.run(body, true, depth)
	if rest, ok := strings.CutPrefix(strings.TrimLeft(body, " \t"), `"`); ok {
		if i := strings.LastIndexByte(rest, '"'); i >= 0 {
			rest = rest[:i] + rest[i+1:]
		}
		v.merge(d.run(rest, true, depth))
	}
	return v
}

// namesCmd reports whether a segment of res runs cmd, by its unwrapped name.
// After the word limit the rest has no segments: it may.
func namesCmd(res Result) bool {
	return slices.Contains(res.Limits, LimitWords) || slices.ContainsFunc(res.Segments, func(s ClassifiedSegment) bool {
		prog, _ := pieceProgram(s.Program, true)
		return prog == "cmd"
	})
}

// posixCmdBodies classifies the body of every cmd /c segment of a POSIX
// command, at any nesting level, one level below its segment. The segments
// of the bodies are appended after those of the command. ClassifyCommand
// has classified the cmd segment itself; a command that names cmd and cannot
// be unwrapped is unknown + indirection. The words after MaxWords are searched
// too: a body there can only raise the class of the command.
func (d *dialectRun) posixCmdBodies(command string) verdict {
	text, _ := truncate(command)
	u := unwrapper{allWords: true}
	effs, _, err := u.tree(text, 0)
	if err != nil {
		return failClosed()
	}
	var v verdict
	var walk func(es []Effective)
	walk = func(es []Effective) {
		for i := range es {
			if body, ok := cmdBody(es[i].Program, es[i].Args); ok {
				v.merge(failClosed())
				v.merge(d.cmdRun(body, es[i].Depth+1))
			}
			walk(es[i].Inner)
		}
	}
	walk(effs)
	return v
}
