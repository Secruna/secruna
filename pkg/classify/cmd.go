// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import "strings"

// cmd /c "<body>" (guard-classification §6.10): the body is classified by
// the piece rule with the separators &, &&, ||, | and the cmd read list
// (splitPieces and pieceProgram with cmd set). The cmd segment is the
// interpreters row of §6.7: unknown + indirection, so the command is
// max(body, unknown) and always carries indirection. cmd is never a dialect
// of its own (§6.1 rule 2): it is reached from a segment of a POSIX command
// (posixCmdBodies) or from a piece of a PowerShell command (rowShell).

// cmdBody returns the body of cmd /c or cmd /k: the words after the option,
// joined with spaces, as cmd.exe reads its command line. program is matched
// in any case, with or without .exe or a directory prefix.
func cmdBody(program string, args []string) (body string, ok bool) {
	if prog, row := pieceProgram(program, true); prog != "cmd" || row != rowShell {
		return "", false
	}
	for i, a := range args {
		if strings.EqualFold(a, "/c") || strings.EqualFold(a, "/k") {
			return strings.Join(args[i+1:], " "), true
		}
	}
	return "", false
}

// posixCmdBodies classifies the body of every cmd /c segment of a POSIX
// command, at any nesting level, one level below its segment. The segments
// of the bodies are appended after those of the command. ClassifyCommand
// has classified the cmd segment itself; a command that names cmd and cannot
// be unwrapped is unknown + indirection.
func (d *dialectRun) posixCmdBodies(command string) verdict {
	text, _ := truncate(command)
	effs, err := Unwrap(text)
	if err != nil {
		return failClosed()
	}
	var v verdict
	var walk func(es []Effective)
	walk = func(es []Effective) {
		for i := range es {
			if body, ok := cmdBody(es[i].Program, es[i].Args); ok {
				v.merge(failClosed())
				v.merge(d.run(body, true, es[i].Depth+1))
			}
			walk(es[i].Inner)
		}
	}
	walk(effs)
	return v
}
