// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"path"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/classify"
)

// The limits of following a referenced script (scan-engine §3.2): the
// first MaxFollowLines lines of a script of at most MaxFollowBytes.
const (
	MaxFollowLines = 200
	MaxFollowBytes = 512 << 10
	// MaxFollowScripts is the number of distinct scripts followed per unit;
	// a further script is recorded unparsed. Not in §3.2: it bounds the
	// followed nodes of a unit to MaxFollowScripts*MaxFollowLines.
	MaxFollowScripts = 64
)

// reasonUnresolvedPath is the Unknown reason of runs_tracked_script when the
// script path holds an expansion that the producer does not resolve.
const reasonUnresolvedPath = "script_path_unresolved"

// scriptInterpreters are the interpreters producer rule 2 skips before the
// program token (scan-engine §3.4).
var scriptInterpreters = []string{"sh", "bash", "node", "python", "python3", "deno", "bun"} //nolint:gochecknoglobals // immutable data list

// rootPrefixes are expansions that name the unit root in hook and workflow
// commands; a token that starts with one is resolved from the root.
var rootPrefixes = []string{ //nolint:gochecknoglobals // immutable data list
	"$CLAUDE_PROJECT_DIR/", "${CLAUDE_PROJECT_DIR}/", "$GITHUB_WORKSPACE/", "${GITHUB_WORKSPACE}/",
}

// programToken returns the program token of producer rule 2: the first
// argument that is not an option after a skipped interpreter (none when an
// option makes it run inline code), else the program itself when it is a
// path. "" means the command runs no script file.
func programToken(seg classify.Segment) string {
	base := programBase(seg.Program)
	if !slices.Contains(scriptInterpreters, base) {
		if strings.Contains(seg.Program, "/") {
			return seg.Program
		}
		return ""
	}
	for i, a := range seg.Args {
		switch {
		case interpreterInline(base, a):
			return ""
		case strings.HasPrefix(a, "-"):
		case i == 0 && a == "run" && (base == "deno" || base == "bun"):
		default:
			return a
		}
	}
	return ""
}

// interpreterInline distinguishes interpreter-specific code/module options
// from file options: shell -e, -m and -p still permit a script operand.
func interpreterInline(base, arg string) bool {
	switch base {
	case "sh", "bash":
		// Shell short options may be grouped, e.g. -ec.
		return strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.Contains(arg, "c")
	case "python", "python3":
		return arg == "-c" || arg == "-m"
	case "node", "bun":
		return arg == "-e" || arg == "-p" || arg == "--eval" || arg == "--print"
	case "deno":
		return arg == "eval"
	}
	return false
}

// runsTrackedScript applies producer rule 2 to a command: it returns
// runs_tracked_script and the unit-relative script path ("" when the command
// runs no script inside the unit root). The path resolves from s.dir; an
// absolute or home path, or one that leaves the root, is outside (false).
// Unknown when the command does not parse, the path holds an unresolved
// expansion, or the index is unknown (no index, a user unit, an index that
// cannot answer).
func runsTrackedScript(u UnitInput, s cmdSource) (model.Value, string) {
	l := model.Loc{Line: s.line}
	no := model.NewBool(false, l)
	parsed, err := classify.Parse(s.text)
	if err != nil {
		return model.NewUnknown(reasonUnparsed, l), ""
	}
	if len(parsed.Segments) == 0 {
		return no, ""
	}
	tok, dir := programToken(parsed.Segments[0]), s.dir
	if tok == "" {
		return no, ""
	}
	for _, pre := range rootPrefixes {
		if rest, ok := strings.CutPrefix(tok, pre); ok {
			tok, dir = rest, ""
			break
		}
	}
	switch {
	case strings.ContainsAny(tok, "$`"):
		return model.NewUnknown(reasonUnresolvedPath, l), ""
	case path.IsAbs(tok) || strings.HasPrefix(tok, "~") || strings.Contains(tok, `\`):
		return no, ""
	}
	p := path.Clean(path.Join(dir, tok))
	if p == "." || p == ".." || strings.HasPrefix(p, "../") {
		return no, ""
	}
	for _, f := range u.Files {
		if f.Path == p && f.Symlink == "outside" {
			return no, ""
		}
	}
	if u.Kind != "repository" || u.Tracked == nil {
		return model.NewUnknown(reasonGitIndex, l), p
	}
	switch u.Tracked(p) {
	case gitindex.TrackedTrue:
		return model.NewBool(true, l), p
	case gitindex.TrackedFalse:
		return no, p
	case gitindex.TrackedUnknown:
	}
	return model.NewUnknown(reasonGitIndex, l), p
}

// follow emits the followed_script nodes of the first MaxFollowLines lines
// of script, a tracked file of the unit that inv runs, each linked to inv by
// invoked_by. The script is read, never executed, and not followed further.
// A script that cannot be read or is larger than MaxFollowBytes yields no
// node and an Unparsed record naming command. A script is followed once per
// unit, linked to its first invoker; later invokers name it by script_path.
// Past MaxFollowScripts distinct scripts, a script is not read and is
// recorded unparsed.
func (p *commandProducer) follow(inv model.Node, s cmdSource, script string) {
	if p.followed[script] {
		return
	}
	p.followed[script] = true
	if p.in.ReadFile == nil || len(p.followed) > MaxFollowScripts {
		p.unparsed(script)
		return
	}
	data, err := p.in.ReadFile(script, MaxFollowBytes)
	if err != nil || len(data) > MaxFollowBytes {
		p.unparsed(script)
		return
	}
	text := firstLines(normalizeEOL(strings.TrimPrefix(string(data), "\ufeff")), MaxFollowLines)
	in := Input{Unit: p.u.ID, Path: script}
	doc, diags := ShellScripts(p.ctx, in, []Script{NewScript(text, 1, true)})
	p.out.Diagnostics = append(p.out.Diagnostics, diags...)
	if doc == nil {
		p.unparsed(script)
		return
	}
	none := model.Loc{}
	by := model.NewMap([]model.Member{
		{Key: "file", Value: model.NewString(inv.File, "", none)},
		{Key: "source_kind", Value: str(s.kind)},
		{Key: "source_ref", Value: model.NewString(s.ref, "", none)},
		{Key: "line", Value: model.NewInt(int64(s.line), none)},
		{Key: "column", Value: model.NewInt(int64(s.column), none)},
	}, none)
	common := model.Node{
		Kind: KindCommand, Unit: p.u.ID, File: script, Scope: inv.Scope, Client: inv.Client,
		GitTracked: model.NewBool(true, none),
	}
	p.emitShell(common, doc, cmdFollowed, "", by)
}

// firstLines returns the first n lines of text.
func firstLines(text string, n int) string {
	end := 0
	for i := 0; i < n; i++ {
		j := strings.IndexByte(text[end:], '\n')
		if j < 0 {
			return text
		}
		end += j + 1
	}
	return text[:end]
}
