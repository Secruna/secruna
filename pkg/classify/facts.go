// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Fact is a command shape that the dangerous-command patterns of
// scan-rules-catalogue §2.4 are built from.
type Fact string

// Facts of a segment.
const (
	// FactDownloadIntoInterpreter: a downloader (curl, wget, iwr,
	// Invoke-WebRequest) in an earlier stage of the same pipeline feeds this
	// shell or interpreter, which reads standard input (download_exec).
	FactDownloadIntoInterpreter Fact = "download_into_interpreter"
	// FactDecodeExec: a decoder (base64 -d, xxd -r, openssl enc -d) in an
	// earlier stage feeds this shell or interpreter, or the segment is
	// PowerShell -EncodedCommand (decode_exec).
	FactDecodeExec Fact = "decode_and_execute"
	// FactInlineInterpreter: the segment runs inline code: sh -c, eval, or an
	// interpreter with inline code such as python -c (inline_interpreter).
	FactInlineInterpreter Fact = "inline_interpreter"
)

// CommandFacts are the facts of a command line, one entry per effective
// segment.
type CommandFacts struct {
	// Segments are the effective segments in source order; the inner
	// segments of a shell body or eval words follow their segment.
	Segments []SegmentFacts
}

// SegmentFacts are the facts of one effective segment (Unwrap).
type SegmentFacts struct {
	Program  string   // effective program, base name
	Args     []string // words after the effective program; nil when none
	Wrappers []string // removed wrappers, outermost first
	// Flags are the words of Args that start with '-', up to "--", with the
	// value of --name=value removed; sorted and unique.
	Flags  []string
	Redirs []Redir
	Depth  int
	// Pipeline numbers the pipeline the segment is a stage of, from 1 and
	// unique within the command; 0 when the segment is in no pipeline.
	// Segments inside a compound stage, ( … ) | sh, share its stage.
	Pipeline int
	Stage    int // 0-based stage within Pipeline
	// InlineCode is the code of an interpreter with inline code, the body of
	// sh -c or watch, or the joined eval words.
	InlineCode string
	Facts      []Fact // sorted and unique
}

// Has reports whether any segment has fact f.
func (c CommandFacts) Has(f Fact) bool {
	for _, s := range c.Segments {
		if slices.Contains(s.Facts, f) {
			return true
		}
	}
	return false
}

// Internal inconsistencies, reported rather than guessed around.
var (
	errAlignment = errors.New("classify: pipeline positions do not align with the segments")
	errBody      = errors.New("classify: the body of a nested command was not found")
)

// Facts unwraps command and returns the facts of every effective segment. It
// never executes anything. On any error the result has no segments: a
// *SyntaxError when the command or a nested body does not parse, a
// *LimitError when a limit is exceeded. An error means the command was not
// assessed; the caller lowers its confidence (scan-engine §3.1 rule 5) and
// must not read the empty result as a command without dangerous facts.
func Facts(command string) (CommandFacts, error) {
	effs, err := Unwrap(command)
	if err != nil {
		return CommandFacts{}, err
	}
	b := factsBuilder{}
	if err := b.level(command, effs); err != nil {
		return CommandFacts{}, err
	}
	return CommandFacts{Segments: b.out}, nil
}

type factsBuilder struct {
	out   []SegmentFacts
	pipes int // pipelines numbered so far, over all levels
}

// level adds the facts of effs, the effective segments of command, and of
// their inner bodies.
func (b *factsBuilder) level(command string, effs []Effective) error {
	pos, err := b.positions(command)
	if err != nil {
		return err
	}
	if len(pos) != len(effs) {
		return errAlignment
	}
	segs := make([]SegmentFacts, len(effs))
	for i, e := range effs {
		if isPowerShell(e.Program) && !isLocalPath(e.Word) {
			e = powerShellFacts(e)
			effs[i] = e
		}
		args := e.Args
		if len(args) == 0 {
			args = nil
		}
		segs[i] = SegmentFacts{
			Program: e.Program, Args: args, Wrappers: e.Wrappers, Flags: flagsOf(e.Args),
			Redirs: e.Source.Redirs, Depth: e.Depth, Pipeline: pos[i].pipe, Stage: pos[i].stage,
		}
	}
	for i, e := range effs {
		var facts []Fact
		if isInline(e) {
			facts = append(facts, FactInlineInterpreter)
		}
		if e.Form == FormInline && slices.Contains([]string{"-EncodedCommand", "-enc", "-e"}, e.Inline.Option) && isPowerShell(e.Program) {
			facts = append(facts, FactDecodeExec)
		}
		if segs[i].Pipeline != 0 && (e.Form == FormShellStdin || e.Form == FormStdin) {
			for j := range effs {
				if segs[j].Pipeline != segs[i].Pipeline || segs[j].Stage >= segs[i].Stage {
					continue
				}
				if isDownloader(effs[j].Program) {
					facts = append(facts, FactDownloadIntoInterpreter)
				}
				if isDecoder(effs[j]) {
					facts = append(facts, FactDecodeExec)
				}
			}
		}
		slices.Sort(facts)
		segs[i].Facts = slices.Compact(facts)
	}
	for i, e := range effs {
		segs[i].InlineCode = e.body // also of a body that is not literal, which has no Inner
		if e.Inline != nil {
			segs[i].InlineCode = e.Inline.Code
		}
		b.out = append(b.out, segs[i])
		if len(e.Inner) == 0 {
			continue
		}
		body, ok := bodyOf(e)
		if !ok {
			return errBody
		}
		if err := b.level(body, e.Inner); err != nil {
			return err
		}
	}
	return nil
}

func isInline(e Effective) bool {
	return e.Form == FormInline || e.Form == FormEval || (e.Form == FormShellCommand && isShell(e.Program))
}

func isPowerShell(p string) bool {
	p = strings.TrimSuffix(strings.ToLower(p), ".exe")
	return p == "pwsh" || p == "powershell"
}

// powerShellFacts reads CLI options without the POSIX attached-short-option
// rule (which would read -ExecutionPolicy as -e plus code). Keep the original
// program and arguments for callers; this only adjusts the Scan facts.
func powerShellFacts(e Effective) Effective {
	e.Form, e.Inline = FormPlain, nil
	for i := 0; i < len(e.Args); i++ {
		opt := strings.ToLower(e.Args[i])
		encoded := opt == "-ec" || (len(opt) >= 2 && strings.HasPrefix("-encodedcommand", opt))
		command := len(opt) >= 2 && strings.HasPrefix("-command", opt)
		switch {
		case encoded || command:
			if i+1 == len(e.Args) || e.Args[i+1] == "" {
				return e
			}
			option := "-Command"
			if encoded {
				option = "-EncodedCommand"
			}
			e.Form, e.Inline = FormInline, &Inline{Option: option, Code: e.Args[i+1]}
			return e
		case opt == "-file" || opt == "-f" || !strings.HasPrefix(opt, "-"):
			e.Form = FormFile
			return e
		case slices.Contains([]string{
			"-executionpolicy", "-ep", "-ex", "-inputformat", "-inp", "-outputformat", "-o", "-of",
			"-windowstyle", "-w", "-workingdirectory", "-wd", "-configurationname", "-encodedarguments", "-ea",
		}, opt):
			i++ // option value, never inline code or another option
			if i == len(e.Args) {
				return e
			}
		case slices.Contains([]string{
			"-noprofile", "-nop", "-nologo", "-nol", "-noexit", "-noe",
			"-noninteractive", "-noni", "-sta", "-mta",
		}, opt):
		default:
			return e // unrecognised syntax is not a known execution shape
		}
	}
	e.Form = FormStdin
	return e
}

func isDownloader(p string) bool {
	p = strings.ToLower(p)
	return p == "curl" || p == "curl.exe" || p == "wget" || p == "wget.exe" || p == "iwr" || p == "invoke-webrequest"
}

// isDecoder reports base64 -d/-D/--decode, xxd -r and openssl enc -d or
// openssl base64 -d.
func isDecoder(e Effective) bool {
	flags := flagsOf(e.Args)
	short := func(c string) bool {
		return slices.ContainsFunc(flags, func(f string) bool { return f[1] != '-' && strings.ContainsAny(f[1:], c) })
	}
	switch e.Program {
	case "base64":
		return slices.Contains(flags, "--decode") || short("dD")
	case "xxd":
		return slices.ContainsFunc(flags, func(f string) bool { return strings.HasPrefix(f, "-r") })
	case "openssl":
		return len(e.Args) > 0 && (e.Args[0] == "enc" || e.Args[0] == "base64") && slices.Contains(flags, "-d")
	}
	return false
}

// flagsOf returns the option words of args up to "--", sorted and unique.
func flagsOf(args []string) []string {
	var out []string
	for _, a := range args {
		if a == "--" {
			break
		}
		if len(a) > 1 && a[0] == '-' {
			k, _, _ := strings.Cut(a, "=")
			if !strings.HasPrefix(k, "--") {
				k = a
			}
			out = append(out, k)
		}
	}
	return sortedSet(out)
}

// bodyOf returns the exact source text Unwrap parsed for e.Inner.
func bodyOf(e Effective) (string, bool) {
	body, _, ok := bodyTree(e)
	return body, ok
}

// bodyTree returns the body and tree retained by Unwrap. Parsed segments
// omit operators, so matching argument parses cannot identify the body:
// a decoy separated by semicolons can match a body containing a pipeline.
func bodyTree(e Effective) (string, *syntax.File, bool) {
	return e.body, e.tree, e.tree != nil
}

// stagePos is the pipeline position of one segment.
type stagePos struct{ pipe, stage int }

// stager walks the syntax tree in the order of Parse's walker and records
// the pipeline position of every segment Parse produces.
type stager struct {
	b         *factsBuilder
	stages    map[*syntax.Stmt]stagePos
	flat      map[*syntax.BinaryCmd]bool
	ctx       stagePos // position of the enclosing compound stage
	inherit   bool     // inside a compound command with redirections
	inherited int
	out       []stagePos
}

// positions returns the pipeline position of each segment of Parse(command).
func (b *factsBuilder) positions(command string) ([]stagePos, error) {
	f, err := parseShell(command, syntax.LangBash)
	if err != nil {
		if f, err = parseShell(command, syntax.LangPOSIX); err != nil {
			return nil, err
		}
	}
	s := stager{b: b, stages: map[*syntax.Stmt]stagePos{}, flat: map[*syntax.BinaryCmd]bool{}}
	s.visit(f)
	return s.out, nil
}

func isPipe(c syntax.Command) (*syntax.BinaryCmd, bool) {
	bc, ok := c.(*syntax.BinaryCmd)
	return bc, ok && (bc.Op == syntax.Pipe || bc.Op == syntax.PipeAll)
}

// pipeline numbers a pipeline and its stages, flattening a | b | c.
func (s *stager) pipeline(bc *syntax.BinaryCmd) {
	s.b.pipes++
	id, n := s.b.pipes, 0
	var add func(st *syntax.Stmt)
	add = func(st *syntax.Stmt) {
		if inner, ok := isPipe(st.Cmd); ok && len(st.Redirs) == 0 && !st.Negated && !st.Background {
			s.flat[inner] = true
			add(inner.X)
			add(inner.Y)
			return
		}
		s.stages[st] = stagePos{id, n}
		n++
	}
	add(bc.X)
	add(bc.Y)
}

func (s *stager) visit(node syntax.Node) {
	syntax.Walk(node, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.BinaryCmd:
			if _, ok := isPipe(n); ok && !s.flat[n] {
				s.flat[n] = true
				s.pipeline(n)
			}
		case *syntax.Stmt:
			pos, staged := s.stages[n]
			if !staged {
				pos = s.ctx
			}
			if !isCompound(n.Cmd) {
				s.stmt(n, pos)
				return true
			}
			if !staged && len(n.Redirs) == 0 {
				return true
			}
			saved := s.ctx
			s.ctx = pos
			if len(n.Redirs) > 0 {
				s.compound(n)
			} else {
				s.visit(n.Cmd)
			}
			s.ctx = saved
			return false
		case *syntax.CmdSubst:
			s.nested(n.Stmts, false, stagePos{})
			return false
		case *syntax.ProcSubst:
			s.nested(n.Stmts, false, stagePos{})
			return false
		case *syntax.Subshell:
			s.nested(n.Stmts, s.inherit, s.ctx)
			return false
		}
		return true
	})
}

// stmt mirrors walker.stmt: which statements are segments.
func (s *stager) stmt(st *syntax.Stmt, pos stagePos) {
	switch st.Cmd.(type) {
	case *syntax.CallExpr, *syntax.DeclClause:
	case nil:
		if len(st.Redirs) == 0 {
			return
		}
	default:
		return
	}
	if s.inherit {
		s.inherited++
	}
	s.out = append(s.out, pos)
}

// compound mirrors walker.compound, including its <none> segment.
func (s *stager) compound(st *syntax.Stmt) {
	for _, r := range st.Redirs {
		s.visit(r)
	}
	saved, before := s.inherit, s.inherited
	s.inherit = true
	s.visit(st.Cmd)
	if s.inherited == before {
		s.out = append(s.out, s.ctx)
	}
	s.inherit = saved
}

// nested mirrors walker.nested.
func (s *stager) nested(stmts []*syntax.Stmt, inherit bool, ctx stagePos) {
	savedInh, savedCtx := s.inherit, s.ctx
	s.inherit, s.ctx = inherit, ctx
	for _, st := range stmts {
		s.visit(st)
	}
	s.inherit, s.ctx = savedInh, savedCtx
}

// ParseVector is one line of testdata/conformance/classify/parse.jsonl
// (guard-classification §9.1). Exactly one of Segments and Error is set.
type ParseVector struct {
	ID       string           `json:"id"`
	Origin   string           `json:"origin"`
	Status   string           `json:"status,omitempty"`
	Why      string           `json:"why"`
	Cmd      string           `json:"cmd"`
	Segments *[]VectorSegment `json:"segments,omitempty"`
	// Error is "syntax" or "limit:<LimitError.Limit>".
	Error string `json:"error,omitempty"`
}

// VectorSegment is the expected facts of one segment. Args, Wrappers, Flags
// and Pipeline with Stage are checked only when present; Facts always.
type VectorSegment struct {
	Program  string   `json:"program"`
	Args     []string `json:"args,omitempty"`
	Wrappers []string `json:"wrappers,omitempty"`
	Flags    []string `json:"flags,omitempty"`
	Facts    []string `json:"facts,omitempty"`
	Depth    int      `json:"depth,omitempty"`
	Pipeline *int     `json:"pipeline,omitempty"`
	Stage    *int     `json:"stage,omitempty"`
}

// provenance is the header record of ADR 0020 decision 2 on line 1.
type provenance struct {
	Provenance *struct {
		Origin       string `json:"origin"`
		Date         string `json:"date"`
		ClientNames  bool   `json:"reviewed_for_client_names"`
		Confidential bool   `json:"reviewed_for_confidential_content"`
	} `json:"provenance"`
}

// ParseVectors decodes parse vectors in JSON Lines form, for the tests of
// this module and of the platform repository. Line 1 is the provenance header of ADR 0020 decision 2.
// It fails closed: a missing or incomplete header, an empty file or line, an
// unknown field, a missing id, origin or why, a duplicate id, a vector with
// both or neither of segments and error, and a pipeline without a stage are
// errors. No error echoes the content of a line.
func ParseVectors(data []byte) ([]ParseVector, error) {
	var out []ParseVector
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, 2*MaxInputBytes)
	var h provenance
	if !sc.Scan() || json.Unmarshal(sc.Bytes(), &h) != nil || h.Provenance == nil || h.Provenance.Origin == "" ||
		h.Provenance.Date == "" || !h.Provenance.ClientNames || !h.Provenance.Confidential {
		return nil, errors.New("parse vectors: line 1 is not a complete provenance header")
	}
	for n := 2; sc.Scan(); n++ {
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.DisallowUnknownFields()
		var v ParseVector
		if err := dec.Decode(&v); err != nil {
			return nil, fmt.Errorf("line %d: not a parse vector", n)
		}
		if err := v.check(); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if seen[v.ID] {
			return nil, fmt.Errorf("line %d: duplicate id", n)
		}
		seen[v.ID] = true
		out = append(out, v)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("parse vectors: %w", err)
	}
	if len(out) == 0 {
		return nil, errors.New("parse vectors: no vector")
	}
	return out, nil
}

func (v ParseVector) check() error {
	switch {
	case v.ID == "" || v.Why == "":
		return errors.New("missing id or why")
	case v.Origin != "new" && v.Origin != "v1":
		return errors.New("origin is neither new nor v1")
	case (v.Segments == nil) == (v.Error == ""):
		return errors.New("needs exactly one of segments and error")
	case v.Error != "" && v.Error != "syntax" && !strings.HasPrefix(v.Error, "limit:"):
		return errors.New("error is neither syntax nor limit:<name>")
	}
	if v.Segments != nil {
		for _, s := range *v.Segments {
			if (s.Pipeline == nil) != (s.Stage == nil) {
				return errors.New("pipeline and stage go together")
			}
		}
	}
	return nil
}
