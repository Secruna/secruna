// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"cmp"
	"context"
	"path"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	scanrules "github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/secrets"
)

// KindCommand is the node kind of one executable string (scan-engine §3.4).
const KindCommand = "command"

// The source_kind values of a command node (scan-engine §3.4).
const (
	cmdHook     = "hook"
	cmdHelper   = "helper"
	cmdMCP      = "mcp_server"
	cmdSetup    = "setup_script"
	cmdNotify   = "notify"
	cmdScript   = "script_line"
	cmdProfile  = "profile_line"
	cmdAlias    = "alias"
	cmdGHA      = "gha_run"
	cmdFollowed = "followed_script"
)

// fishProfile is the base name of the fish profile, whose alias command has a
// syntax of its own.
const fishProfile = "config.fish"

// profileNames are the base names of the POSIX-family shell profiles of
// §2.2.6. Every *.ps1 of user scope is a PowerShell profile.
var profileNames = []string{".zshrc", ".zprofile", ".bashrc", ".bash_profile", ".profile", fishProfile} //nolint:gochecknoglobals // immutable data list

// CommandInput is what the command producer reads besides the unit's files.
type CommandInput struct {
	// Nodes are the unit's nodes; the hook and mcp_server nodes among them
	// are the hook, mcp_server and MCP helper sources; the helpers of
	// Claude Code settings are read from the files.
	Nodes []model.Node
	// ReadFile reads a unit-relative file of the unit and returns at most
	// limit+1 bytes of it. It is used only to follow a tracked script; nil
	// follows nothing (every script to follow is then recorded unparsed).
	// The reader must confine resolution to the unit root, including symlinks
	// in every path component, and return an error for links leaving it.
	// This must hold at read time even for paths absent from discovery or
	// changed since discovery. A refusal yields an Unparsed command record.
	ReadFile func(path string, limit int64) ([]byte, error)
}

// cmdSource is one executable string and where it came from.
type cmdSource struct {
	kind, ref string
	line      int
	column    int
	text      string
	// known is false when the string could not be determined (not a
	// string, truncated); every field derived from it is then Unknown.
	known bool
	// fallback is set when the shell parser fell back to lines or cut the
	// line; rules then cap their confidence (§3.1 rule 5).
	fallback bool
	// dir is the unit-relative directory a relative script path resolves
	// from; "" is the unit root, unknownDir a directory that is not known.
	dir string
	// notShell is set when another program than a shell reads the text: what
	// it runs is then not taken from a shell reading of it.
	notShell bool
	// lineText is the whole profile line of an alias, whose text is only
	// the alias body. Empty for every other kind, whose line is text.
	lineText string
}

// unknownDir is the dir of a command whose directory holds an expansion or is
// not a string: a relative script path is then Unknown. No path holds a NUL.
const unknownDir = "\x00"

// workDir is the directory named by a working-directory or cwd value. One
// outside the unit root is kept as written.
func workDir(s string) string {
	for _, root := range rootDirs {
		if rest, ok := strings.CutPrefix(s, root); ok && (rest == "" || rest[0] == '/') {
			s = "." + rest
			break
		}
	}
	if strings.ContainsAny(s, "$`%\\") || strings.HasPrefix(s, "~") {
		return unknownDir
	}
	return path.Clean(s)
}

type commandProducer struct {
	ctx context.Context
	u   UnitInput
	in  CommandInput
	out Produced
	// followed are the scripts already followed or refused for the cap; a
	// script is followed once per unit.
	followed map[string]bool
	// followedNodes counts the followed_script nodes against MaxFollowNodes.
	followedNodes int
}

// ModelCommands builds one command node per executable string of the unit
// (scan-engine §3.4): hook commands and MCP stdio command lines and
// helpers from in.Nodes, then per file in walk order the helpers of Claude
// Code settings files, Cursor setup scripts, Codex notify, workflow run:
// lines, shell profile lines and aliases, and script and recipe lines. A
// command that runs a tracked script of the unit is followed by the
// followed_script nodes of that script's first 200 lines
// (model_command_follow.go). Nothing is executed. A file that does not parse
// yields no node and an Unparsed record naming command.
func ModelCommands(ctx context.Context, u UnitInput, in CommandInput) Produced {
	p := &commandProducer{ctx: ctx, u: u, in: in, followed: map[string]bool{}}
	for _, n := range in.Nodes {
		switch n.Kind {
		case KindHook:
			// A handler of unknown type may run a command: its node has
			// Unknown fields (command_line is Unknown) rather than none.
			if t, ok := nodeField(n, "handler_type").Str(); t == "command" || !ok {
				p.emit(n, valueSource(cmdHook, "", nodeField(n, "command_line")), model.NewNull(model.Loc{}))
			}
		case KindMCPServer:
			p.fromMCP(n)
		}
	}
	for _, f := range u.Files {
		if len(f.Keys) == 0 {
			p.fromFile(f)
		}
	}
	// A script that is a file of the unit and also followed is parsed twice.
	seen := map[Diagnostic]bool{}
	p.out.Diagnostics = slices.DeleteFunc(p.out.Diagnostics, func(d Diagnostic) bool {
		dup := seen[d]
		seen[d] = true
		return dup
	})
	return p.out
}

// nodeField is a field of n, null when absent.
func nodeField(n model.Node, key string) model.Value {
	for _, m := range n.Fields {
		if m.Key == key {
			return m.Value
		}
	}
	return model.NewNull(model.Loc{})
}

// valueSource is the source of a model string value; ref defaults to the
// value's line.
func valueSource(kind, ref string, v model.Value) cmdSource {
	s := cmdSource{kind: kind, ref: ref, line: v.Loc().Line, column: v.Loc().Col}
	if ref == "" {
		s.ref = lineRef(s.line)
	}
	s.text, s.known = v.Str()
	return s
}

func lineRef(line int) string { return ShellCommand{Line: line}.Key() }

// fromMCP emits the stdio command line of an MCP entry, its program and
// arguments shell-quoted, and each helper command.
func (p *commandProducer) fromMCP(n model.Node) {
	null := model.NewNull(model.Loc{})
	key, _ := nodeField(n, "key").Str()
	if cmd := nodeField(n, "command"); cmd.Kind() != model.KindNull {
		s := valueSource(cmdMCP, key, commandLine(str("command"), cmd, nodeField(n, "args")))
		if cwd := nodeField(n, "cwd"); cwd.Kind() != model.KindNull {
			d, ok := cwd.Str()
			if s.dir = workDir(d); !ok {
				s.dir = unknownDir
			}
		}
		p.emit(n, s, null)
	}
	for _, h := range nodeField(n, "helper_commands").Items() {
		k, _ := h.Get("key")
		ks, _ := k.Str()
		c, _ := h.Get("command")
		p.emit(n, valueSource(cmdHelper, key+"/"+ks, c), null)
	}
}

// fromFile emits the commands of one file chosen by its client, path and
// scope.
func (p *commandProducer) fromFile(f FileInput) {
	base := path.Base(f.Path)
	switch {
	case isSkillScript(f):
		p.skillScript(f)
	case isPluginMCPFile(f):
		p.pluginMCP(f)
	case isPluginManifest(f) && f.Parsed:
		p.inlineMCP(f)
	case f.Settings && f.Client == ClientClaudeCode && (f.Format == "json" || f.Format == "jsonc"):
		p.claudeHelpers(f)
	case f.Client == "cursor" && (f.Path == ".cursor/environment.json" || f.Path == ".cursor/worktrees.json"):
		p.setupScripts(f)
	case f.Client == "codex" && f.Format == "toml" && base != "requirements.toml":
		p.notify(f)
	case strings.HasPrefix(f.Path, ".github/workflows/") &&
		(strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")):
		p.workflow(f)
	case f.Scope == model.ScopeUser && (slices.Contains(profileNames, base) || isPS1(base)):
		p.shellFile(f, cmdProfile, "")
	case isRepoScope(f.Scope) && isScriptFile(base):
		dir := ""
		if !isShellScript(base) && !isPS1(base) {
			dir = path.Dir(f.Path) // package.json and recipes run in their directory
			if base == devcontainerFile {
				dir = path.Dir(dir) // the workspace folder, which holds .devcontainer
			}
			if dir == "." {
				dir = ""
			}
		}
		p.shellFile(f, cmdScript, dir)
	}
}

func isShellScript(base string) bool {
	ext := path.Ext(base)
	return ext == ".sh" || ext == ".bash" || ext == ".zsh"
}

// isScriptFile reports whether base names a file of §2.2.6 that the shell
// parser reads (extractScripts), or a PowerShell script.
func isScriptFile(base string) bool {
	lower := strings.ToLower(base)
	return isShellScript(base) || isPS1(base) || base == "package.json" || base == devcontainerFile || isComposeFile(lower) || lower == "makefile" || base == "GNUmakefile" ||
		strings.HasSuffix(lower, ".mk") || lower == "justfile" || lower == ".justfile" ||
		strings.HasSuffix(lower, ".just") || lower == "taskfile.yml" || lower == "taskfile.yaml" ||
		lower == "dockerfile" || lower == "containerfile" || strings.HasPrefix(lower, "dockerfile.") ||
		strings.HasSuffix(lower, ".dockerfile")
}

func (p *commandProducer) unparsed(file string) {
	p.out.Unparsed = append(p.out.Unparsed, Unparsed{Unit: p.u.ID, Path: file, Kinds: []string{KindCommand}})
}

// timeouts keeps the parse_timeout diagnostics of a file whose other
// diagnostics the settings or workflow producer reports: that producer ran
// under another budget, so it does not know of a timeout here.
func (p *commandProducer) timeouts(diags []Diagnostic) {
	for _, d := range diags {
		if d.Code == CodeParseTimeout {
			p.out.Diagnostics = append(p.out.Diagnostics, d)
		}
	}
}

func (p *commandProducer) input(f FileInput) Input {
	return Input{Unit: p.u.ID, Path: f.Path, Data: f.Data}
}

// shellFile emits one node per command line of a script, recipe or profile
// file; a profile's alias definitions are alias nodes of their bodies.
func (p *commandProducer) shellFile(f FileInput, kind, dir string) {
	read := Shell
	if isPS1(f.Path) {
		read = powerShell
	}
	doc, diags := read(p.ctx, p.input(f))
	p.out.Diagnostics = append(p.out.Diagnostics, diags...)
	if doc == nil {
		p.unparsed(f.Path)
		return
	}
	p.emitShell(commonNode(p.u, f, KindCommand), doc, kind, dir, model.NewNull(model.Loc{}))
}

// powerShell returns the lines of a PowerShell file as fallback commands:
// they are read by the shell rules, so a line in PowerShell syntax of its own
// has Unknown fields. Comment lines and a block comment that starts a line are
// left out; a block comment that is never closed is not taken for one.
func powerShell(ctx context.Context, in Input) (*ShellDoc, []Diagnostic) {
	doc, diags := Lines(ctx, in)
	if doc == nil {
		return nil, diags
	}
	out := &ShellDoc{Fallback: true}
	open := -1 // number of commands before the open block comment
	for _, l := range doc.Lines {
		text := l.Text
		if open < 0 && strings.HasPrefix(strings.TrimSpace(text), "<#") {
			open = len(out.Commands)
		}
		if open >= 0 {
			if _, rest, closed := strings.Cut(text, "#>"); closed {
				out.Commands, open, text = out.Commands[:open], -1, strings.TrimSpace(rest)
			}
		}
		if text != "" && !strings.HasPrefix(strings.TrimSpace(text), "#") {
			out.Commands = append(out.Commands, ShellCommand{Line: l.Number, Text: text, Fallback: true, Truncated: l.Truncated})
		}
	}
	return out, diags
}

// powerShellFunction returns the body of a PowerShell function written on one
// line, the form that gives a command fixed arguments in a profile.
func powerShellFunction(text string) (string, bool) {
	head, body, ok := strings.Cut(strings.TrimSpace(text), "{")
	words := strings.Fields(head)
	if !ok || len(words) != 2 || !strings.EqualFold(words[0], "function") || !strings.HasSuffix(body, "}") {
		return "", false
	}
	return strings.TrimSpace(strings.TrimSuffix(body, "}")), true
}

func (p *commandProducer) emitShell(common model.Node, doc *ShellDoc, kind, dir string, by model.Value) {
	for _, c := range doc.Commands {
		s := cmdSource{
			kind: kind, ref: c.Key(), line: c.Line, text: c.Text, known: true, fallback: c.Fallback || c.Truncated,
			dir: dir,
		}
		if kind != cmdProfile {
			p.emit(common, s, by)
			continue
		}
		bodies, only := aliasBodies(c.Text, path.Base(common.File) == fishProfile)
		if isPS1(common.File) {
			body, ok := powerShellFunction(c.Text)
			if bodies, only = nil, ok; ok {
				bodies = []string{body}
			}
		}
		if !only {
			p.emit(common, s, by)
		}
		for _, b := range bodies {
			s.kind, s.text, s.lineText = cmdAlias, b, c.Text
			p.emit(common, s, by)
		}
	}
}

// aliasBodies returns the bodies of the alias definitions of a profile
// statement, in source order. only is true when the statement runs nothing
// but alias commands; a statement that does not parse has no bodies and is
// not only aliases.
func aliasBodies(text string, fish bool) (bodies []string, only bool) {
	parsed, err := classify.Parse(text)
	if err != nil || len(parsed.Segments) == 0 {
		return nil, false
	}
	only = true
	for _, seg := range parsed.Segments {
		if seg.Program != "alias" {
			only = false
			continue
		}
		args := seg.Args
		if fish {
			args = fishAlias(args)
		}
		for _, a := range args {
			if _, body, ok := strings.Cut(a, "="); ok {
				bodies = append(bodies, body)
			}
		}
	}
	return bodies, only
}

// fishAlias returns the definition of a fish alias command as name=body:
// fish also takes the name and the body as two words, and the body may then
// hold a = of its own.
func fishAlias(args []string) []string {
	args = slices.DeleteFunc(slices.Clone(args), func(a string) bool { return strings.HasPrefix(a, "-") })
	if len(args) < 2 || strings.Contains(args[0], "=") {
		return args
	}
	return []string{args[0] + "=" + strings.Join(args[1:], " ")}
}

// setupScripts emits the Cursor setup commands: install, start and
// terminals[].command of environment.json, setup-worktree and
// setup-worktree-unix (a string or a list) of worktrees.json. The exact keys
// are TBC-INT (scan-rules-catalogue SCN-203).
func (p *commandProducer) setupScripts(f FileInput) {
	tree, diags := JSONC(p.ctx, p.input(f))
	p.out.Diagnostics = append(p.out.Diagnostics, diags...)
	if tree == nil || tree.Root.Kind != KindObject {
		p.unparsed(f.Path)
		return
	}
	var vals []*Node
	if path.Base(f.Path) == "environment.json" {
		vals = append(vals, tree.Root.Get("install"), tree.Root.Get("start"))
		if t := tree.Root.Get("terminals"); t != nil && t.Kind == KindArray {
			for _, e := range t.Elements {
				vals = append(vals, e.Get("command"))
			}
		}
	} else {
		for _, k := range []string{"setup-worktree", "setup-worktree-unix"} {
			if v := tree.Root.Get(k); v != nil && v.Kind == KindArray {
				vals = append(vals, v.Elements...)
			} else {
				vals = append(vals, v)
			}
		}
	}
	common := commonNode(p.u, f, KindCommand)
	for _, v := range vals {
		if v != nil {
			s := cmdSource{kind: cmdSetup, ref: v.Pointer, line: v.Start.Line, text: v.String}
			s.known = v.Kind == KindString && !v.Truncated
			p.emit(common, s, model.NewNull(model.Loc{}))
		}
	}
}

// claudeHelpers emits the helper commands of a Claude Code settings file
// (scan-rules-catalogue SCN-107): statusLine.command and
// fileSuggestion.command unless type names another type, then the value of
// each key of the data list claude_helper_keys, in list order. A value that
// is not a string gives a node whose fields are Unknown. A missing
// list panics, and an empty one is refused when the lists load
// (BuiltinListValues), so neither passes for a file without helpers.
// Diagnostics of the file other than a timeout come from the settings
// producer.
func (p *commandProducer) claudeHelpers(f FileInput) {
	tree, diags := JSONC(p.ctx, p.input(f))
	p.timeouts(diags)
	if tree == nil || tree.Root.Kind != KindObject {
		p.unparsed(f.Path)
		return
	}
	common := commonNode(p.u, f, KindCommand)
	helper := func(ref string, at, v *Node) {
		s := cmdSource{kind: cmdHelper, ref: ref, line: at.Start.Line}
		if v != nil {
			s.line, s.text, s.known = v.Start.Line, v.String, v.Kind == KindString && !v.Truncated
		}
		p.emit(common, s, model.NewNull(model.Loc{}))
	}
	for _, k := range []string{"statusLine", "fileSuggestion"} {
		obj := tree.Root.Get(k)
		if obj == nil {
			continue
		}
		if t := obj.Get("type"); t != nil && t.Kind == KindString && t.String != "command" {
			continue
		}
		helper(obj.Pointer+"/command", obj, obj.Get("command"))
	}
	for _, k := range scanrules.BuiltinListValues("claude_helper_keys") {
		if v := tree.Root.Get(k); v != nil {
			helper(v.Pointer, v, v)
		}
	}
}

// notify emits Codex notify, a list of program and arguments, joined
// shell-quoted. Diagnostics of the file other than a timeout come from the
// settings producer.
func (p *commandProducer) notify(f FileInput) {
	doc, diags := TOML(p.ctx, p.input(f))
	p.timeouts(diags)
	if doc == nil {
		p.unparsed(f.Path)
		return
	}
	v, st := tomlValue(doc.Root, "").Get("notify")
	if st == model.StatusAbsent {
		return
	}
	s := cmdSource{kind: cmdNotify, ref: "notify", line: v.Loc().Line, column: v.Loc().Col}
	items := v.Items()
	s.known = v.Kind() == model.KindList && len(items) > 0
	parts := make([]string, 0, len(items))
	for _, it := range items {
		w, ok := it.Str()
		s.known = s.known && ok
		parts = append(parts, shellQuote(w))
	}
	s.text = strings.Join(parts, " ")
	p.emit(commonNode(p.u, f, KindCommand), s, model.NewNull(model.Loc{}))
}

// workflow emits the command lines of every jobs.<id>.steps[].run of a
// workflow. A block scalar's text starts on the line after its indicator. The
// text of a step with another shell than those the parser reads is not
// parsed: each of its lines is a fallback command. The steps of local
// composite actions and reusable workflows have no command node; rules read
// their run text from the expanded step nodes. Diagnostics of the YAML other
// than a timeout come from the workflow producer.
func (p *commandProducer) workflow(f FileInput) {
	in := p.input(f)
	doc, diags := YAML(p.ctx, in)
	p.timeouts(diags)
	if doc == nil {
		p.unparsed(f.Path)
		return
	}
	if doc.Root == nil {
		return
	}
	var scripts []Script
	var sources []model.Node
	var dirs []string
	stepsModel := p.in.Nodes
	if !slices.ContainsFunc(stepsModel, func(n model.Node) bool { return n.File == f.Path && n.Kind == KindStep }) {
		stepsModel = ModelWorkflowSteps(p.ctx, p.u, f, StepInput{}).Nodes
	}
	if jobs := doc.Root.child("jobs"); jobs != nil && jobs.Kind == YAMLMap {
		for _, job := range jobs.Members {
			steps := job.Value.child("steps")
			if steps == nil || steps.Kind != YAMLSeq {
				continue
			}
			for index, step := range steps.Elems {
				run := step.child("run")
				if run == nil || run.Kind == YAMLMap || run.Kind == YAMLSeq {
					continue
				}
				first := run.Pos.Line
				if run.blockScalar {
					first++
				}
				script := NewScript(run.Text, first, run.blockScalar)
				script.raw = !runsShell(step, job.Value, doc.Root)
				scripts = append(scripts, script)
				dirs = append(dirs, runDir(step, job.Value, doc.Root))
				common := commonNode(p.u, f, KindCommand)
				for _, n := range stepsModel {
					id, _ := nodeField(n, "job").Str()
					i, ok := nodeField(n, "index").Int()
					if n.File == f.Path && n.Kind == KindStep && id == job.Name && ok && i == int64(index) {
						common.Fields = n.Fields
						break
					}
				}
				sources = append(sources, common)
			}
		}
	}
	// Each script is parsed on its own, so every command it yields belongs to
	// its step whatever line the parser gives it (folded scalars, line
	// continuations, heredocs, fallback lines).
	docs := make([]*ShellDoc, len(scripts))
	for i, script := range scripts {
		sd, more := ShellScripts(p.ctx, in, []Script{script})
		p.out.Diagnostics = append(p.out.Diagnostics, more...)
		if sd == nil {
			p.unparsed(f.Path)
			return
		}
		docs[i] = sd
	}
	for i, sd := range docs {
		if !scripts[i].raw {
			p.emitShell(sources[i], sd, cmdGHA, dirs[i], model.NewNull(model.Loc{}))
			continue
		}
		for _, c := range sd.Commands {
			p.emit(sources[i], cmdSource{
				kind: cmdGHA, ref: c.Key(), line: c.Line, text: c.Text, known: true, fallback: true,
				dir: dirs[i], notShell: true,
			}, model.NewNull(model.Loc{}))
		}
	}
}

// runSetting is the value of key for a run: step: its own, else that of
// defaults.run of the job, else that of the workflow, else nil.
func runSetting(key string, step, job, workflow *YAMLValue) *YAMLValue {
	v := yamlPath(step, key)
	for _, d := range []*YAMLValue{job, workflow} {
		if v == nil {
			v = yamlPath(d, "defaults", "run", key)
		}
	}
	return v
}

// runsShell reports whether the text of a run: step is shell text: its shell
// setting names a shell that the parser reads, alone or as a command template
// (bash -e {0}). Without the setting it is taken for shell text, the default
// of every runner but Windows. A value that is a mapping or a list, or an
// expression, is not known to name a shell.
func runsShell(step, job, workflow *YAMLValue) bool {
	v := runSetting("shell", step, job, workflow)
	return v == nil || v.Kind != YAMLMap && v.Kind != YAMLSeq && shellName(runProgram(strings.Fields(v.Text)))
}

// runDir is the directory of a run: step: its working-directory setting, else
// the workspace, which is taken for the unit root.
func runDir(step, job, workflow *YAMLValue) string {
	v := runSetting("working-directory", step, job, workflow)
	switch {
	case v == nil:
		return ""
	case v.Kind == YAMLMap || v.Kind == YAMLSeq:
		return unknownDir
	}
	return workDir(v.Text)
}

// yamlPath is the value below v at keys, nil when one is absent.
func yamlPath(v *YAMLValue, keys ...string) *YAMLValue {
	for _, k := range keys {
		if v == nil || v.Kind != YAMLMap {
			return nil
		}
		v = v.child(k)
	}
	return v
}

// emit appends the command node of s with the common fields of common, and
// follows the tracked script it runs unless s is itself a followed line.
func (p *commandProducer) emit(common model.Node, s cmdSource, by model.Value) {
	n := common
	n.Kind, n.AlsoReadBy = KindCommand, slices.Clone(common.AlsoReadBy)
	fields, follow := commandFields(p.u, s)
	n.Fields = append(fields, model.Member{Key: "invoked_by", Value: by})
	switch s.kind {
	case cmdFollowed, cmdScript, cmdProfile, cmdAlias:
		n.Fields = append(n.Fields, model.Member{Key: "source_line", Value: sourceLine(s)})
	}
	if s.kind == cmdGHA {
		for _, key := range []string{"workflow", "job", "index", "workflow_triggers", "job_permissions_effective", "job_reachable_secrets", "job_secrets_inherit"} {
			v, status := common.Root().Get(key)
			if status != model.StatusFound {
				v = model.NewUnknown(reasonUnparsed, model.Loc{})
			}
			n.Fields = append(n.Fields, model.Member{Key: key, Value: v})
		}
	}
	p.out.Nodes = append(p.out.Nodes, n)
	if follow != "" && s.kind != cmdFollowed {
		p.follow(n, s, follow)
	}
}

// sourceLine is the line that anchors a finding on s (scan-engine §5.5), each
// secret replaced by <secret>: the rest of the line tells two lines with a
// secret apart, and a rotated secret changes nothing. When the replaced text
// is itself taken for a secret, the value is a probe like any other.
func sourceLine(s cmdSource) model.Value {
	l := model.Loc{Line: s.line, Col: s.column}
	if !s.known {
		return model.NewUnknown(reasonUnparsed, l)
	}
	text := cmp.Or(s.lineText, s.text)
	var b strings.Builder
	end := 0
	for _, m := range secrets.Detect(text, "") {
		b.WriteString(text[end:m.Start] + "<secret>")
		end = m.End
	}
	return model.NewString(b.String()+text[end:], "command_line", l)
}

// commandFields maps a source to the command fields, in a fixed order, and
// returns the script to follow ("" for none). Program, tokens and segments
// come from pkg/classify; a string that is not known, does not parse or is not
// shell text makes them Unknown and sets parse_fallback. In text that is not
// shell text, only a line that names a script of the unit has a known
// runs_tracked_script.
func commandFields(u UnitInput, s cmdSource) ([]model.Member, string) {
	l := model.Loc{Line: s.line, Col: s.column}
	unknown := model.NewUnknown(reasonUnparsed, l)
	cmdLine, program, sub, tokens, segs := unknown, unknown, unknown, unknown, unknown
	class, tags := str(string(classify.ClassUnknown)), names([]string{classify.TagIndirection})
	fallback, tracked, script := true, unknown, ""
	if s.known {
		cmdLine = model.NewString(s.text, "command_line", l)
		tracked, script = runsTrackedScript(u, s)
		if s.notShell && script == "" {
			tracked = unknown
		}
	}
	if s.known && !s.notShell {
		c := classify.Classify(s.text, classify.Scope{}, nil)
		class, tags, fallback = str(string(c.Class)), names(c.Tags), s.fallback || c.ParseError != ""
		if parsed, err := classify.Parse(s.text); c.ParseError == "" && err == nil {
			program, sub, tokens = model.NewNull(l), model.NewNull(l), model.NewList(nil, l)
			if len(c.Segments) > 0 {
				program, sub = model.NewString(c.Segments[0].Program, "", l), optText(c.Segments[0].Subcommand, l)
			}
			if len(parsed.Segments) > 0 {
				tokens = names(append([]string{parsed.Segments[0].Program}, parsed.Segments[0].Args...))
			}
			segs = segmentList(c.Segments, l)
		}
	}
	scriptPath, follow := model.NewNull(l), ""
	if script != "" {
		scriptPath = model.NewString(script, "", l)
		if b, ok := tracked.Bool(); ok && b {
			follow = script
		}
	}
	return []model.Member{
		{Key: "source_kind", Value: str(s.kind)},
		{Key: "source_ref", Value: model.NewString(s.ref, "", l)},
		{Key: "line", Value: model.NewInt(int64(s.line), l)},
		{Key: "command_line", Value: cmdLine},
		{Key: "program", Value: program},
		{Key: "subcommand", Value: sub},
		{Key: "tokens", Value: tokens},
		{Key: "class", Value: class},
		{Key: "tags", Value: tags},
		{Key: "segments", Value: segs},
		{Key: "parse_fallback", Value: model.NewBool(fallback, l)},
		{Key: "runs_tracked_script", Value: tracked},
		{Key: "script_path", Value: scriptPath},
	}, follow
}

// optText is s, or null when s is empty.
func optText(s string, l model.Loc) model.Value {
	if s == "" {
		return model.NewNull(l)
	}
	return model.NewString(s, "", l)
}

// segmentList maps the classified segments of a command.
func segmentList(segs []classify.SegmentResult, l model.Loc) model.Value {
	items := make([]model.Value, len(segs))
	for i, s := range segs {
		items[i] = model.NewMap([]model.Member{
			{Key: "program", Value: model.NewString(s.Program, "", l)},
			{Key: "subcommand", Value: optText(s.Subcommand, l)},
			{Key: "class", Value: str(string(s.Class))},
			{Key: "tags", Value: names(s.Tags)},
			{Key: "depth", Value: model.NewInt(int64(s.Depth), l)},
		}, l)
	}
	return model.NewList(items, l)
}
