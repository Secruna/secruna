// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// pinnedByDigest reports a reference that ends in @sha256: and 64 hex digits.
func pinnedByDigest(ref string) bool {
	i := strings.LastIndex(ref, "@sha256:")
	return i >= 0 && len(ref)-i-8 == 64 && strings.Trim(ref[i+8:], "0123456789abcdefABCDEF") == ""
}

// isAssign reports a shell word NAME=value that sets a variable for the
// command after it.
func isAssign(w string) bool {
	name, _, ok := strings.Cut(w, "=")
	return ok && name != "" && (name[0] < '0' || name[0] > '9') &&
		strings.Trim(name, "_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") == ""
}

// agentPackages are the npm and PyPI packages of the CLIs of gha_agent_clis.
func agentPackages() []string {
	return []string{
		"@anthropic-ai/claude-code", "@openai/codex", "@google/gemini-cli", "@github/copilot",
		"@sourcegraph/amp", "opencode-ai", "aider-chat",
	}
}

// agentStep is one Bitbucket Pipelines step (ci_job) with its script lines.
type agentStep struct {
	file     string
	job      model.Value
	jobAt    int // position of the ci_job node
	lines    []agentLine
	agent    bool   // a line calls an agent CLI
	unparsed string // reason of a line that cannot be read
}

// agentLine is one script or after-script line: a pipe, or shell commands
// split into words. The commands of a nested script (sh -c, eval, a
// here-document) follow the command that holds it.
type agentLine struct {
	at       int
	loc      Location
	pipe     model.Value
	pipeVars model.Value // what the variables key of the pipe sets
	cmds     []shellCommand
	words    [][]string
	// args are words with the variables that the step sets expanded; open
	// marks a command that shellVars.expand reports as open.
	args [][]string
	open []bool
}

// agentSteps reads the Bitbucket Pipelines steps of nodes in model order.
func agentSteps(nodes []model.Node, clis []agentCLI) []agentStep {
	jobs, order, byJob := bitbucketSteps(nodes)
	at := map[string]int{}
	for i, n := range nodes {
		if n.Kind == model.KindCIJob && stringAt(n.Root(), "platform") == bitbucketPlatform {
			at[n.File+"\x00"+stringAt(n.Root(), "id")] = i
		}
	}
	out := make([]agentStep, 0, len(order))
	for _, k := range order {
		file, _, _ := strings.Cut(k, "\x00")
		jobAt, ok := at[k]
		if !ok {
			jobAt = byJob[k][0]
		}
		s := agentStep{file: file, job: jobs[k], jobAt: jobAt}
		var (
			phase string
			vars  shellVars
		)
		for _, i := range byJob[k] {
			root := nodes[i].Root()
			l := agentLine{at: i, loc: lineLocation(nodes[i])}
			l.pipe, _ = root.Get("pipe")
			if l.pipe.Kind() != model.KindNull {
				l.pipeVars, _ = root.Get("pipe_variables")
				s.lines = append(s.lines, l)
				continue
			}
			run, _ := root.Get("run")
			text, isStr := run.Str()
			if !isStr {
				if run.Kind() != model.KindNull {
					s.unparsed = cmp.Or(s.unparsed, unjudged(run))
				}
				continue
			}
			if p := stringAt(root, "phase"); p != phase || vars == nil {
				phase, vars = p, shellVars{} // each phase is its own shell
			}
			s.read(&l, text, vars, clis, 0)
			s.lines = append(s.lines, l)
		}
		out = append(out, s)
	}
	return out
}

// read adds the commands of a shell text to the line l and reports whether
// one of them calls an agent CLI. A here-document runs in a child shell or is
// data; its text is read as commands too, except when it is the prompt of an
// agent.
func (s *agentStep) read(l *agentLine, text string, vars shellVars, clis []agentCLI, depth int) bool {
	if depth > maxShellDepth {
		s.unparsed = cmp.Or(s.unparsed, reasonUnsupported)
		return false
	}
	calls := false
	for text != "" {
		head, body, rest, _ := cutHeredoc(text)
		if len(head)+1+len(body) >= len(text) { // none, or its end is missing
			head, body, rest = text, "", ""
		}
		stdin, prompt := false, false // the command reads the document
		for _, c := range shellCommands(head) {
			stdin = (stdin && c.piped) || (opensHeredoc(c.text) && !shellDocumentCode(c.text))
			call := s.command(l, c, vars, clis, depth)
			calls, prompt = calls || call, prompt || (call && stdin)
		}
		if body != "" && !prompt && s.read(l, body, maps.Clone(vars), clis, depth+1) {
			calls = true
		}
		text = rest
	}
	return calls
}

// opensHeredoc reports whether a simple command has a here-document; the
// here-string <<< is none.
func opensHeredoc(seg string) bool {
	head, _, _, _ := cutHeredoc(seg + "\n")
	return len(head) <= len(seg)
}

// command adds a simple command to the line l, then the commands of the
// script that it runs with sh -c (in a child shell, which gets every variable
// as if it were exported) or eval. It reports whether one of them calls an
// agent CLI.
func (s *agentStep) command(l *agentLine, c shellCommand, vars shellVars, clis []agentCLI, depth int) bool {
	expanded, open := vars.expand(c.text)
	all := shellWords(expanded)
	args := commandWords(all)
	l.cmds, l.words = append(l.cmds, c), append(l.words, commandWords(shellWords(c.text)))
	l.args, l.open = append(l.args, args), append(l.open, open)
	call := false
	if len(args) > 0 {
		call = agentOf(args, clis) != ""
		s.agent = s.agent || call
		if args[0] == "eval" {
			call = s.read(l, strings.Join(args[1:], " "), vars, clis, depth+1)
		} else if script, ok := shellScript(args[1:]); ok && isShell(path.Base(args[0])) {
			call = s.read(l, script, maps.Clone(vars), clis, depth+1)
		}
	}
	vars.read(all)
	return call
}

// commandWords drops the assignments before the command.
func commandWords(words []string) []string {
	for len(words) > 0 && isAssign(words[0]) {
		words = words[1:]
	}
	return words
}

// evidence is the evidence that every hit of the step carries.
func (s *agentStep) evidence() map[string]model.Value {
	return map[string]model.Value{
		"file":     bbString(s.file),
		"pipeline": bbString(stringAt(s.job, "pipeline")),
		"step":     bbString(cmp.Or(stringAt(s.job, "name"), stringAt(s.job, "id"))),
	}
}

func bbString(v string) model.Value { return model.NewString(v, "", model.Loc{}) }

// runAgentSteps is the Detect loop of both detectors: params, the steps, the
// unassessed record of a step with an unreadable line, and the sorted
// output. hits is called for each step that calls an agent CLI.
func runAgentSteps(ctx context.Context, in DetectInput, hits func(*agentStep, *DetectOutput)) (DetectOutput, error) {
	clis, err := fetchParamsOf(in.Params, in.Lists)
	if err != nil {
		return DetectOutput{}, err
	}
	var out DetectOutput
	for _, s := range agentSteps(in.Nodes.Nodes(), clis) {
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		// A line that cannot be read may be the agent call itself.
		if s.unparsed != "" {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: s.file, Reason: s.unparsed, Detail: detailTextLine})
		}
		if s.agent {
			hits(&s, &out)
		}
	}
	slices.SortStableFunc(out.Hits, CompareHits)
	// A step used twice in a pipeline, or a flag used twice on a line, is one
	// finding.
	out.Hits = slices.CompactFunc(out.Hits, func(a, b DetectHit) bool { return CompareHits(a, b) == 0 })
	slices.SortFunc(out.Unassessed, func(a, b Unassessed) int {
		return strings.Compare(a.Path+"\x00"+a.Reason+"\x00"+a.Detail, b.Path+"\x00"+b.Reason+"\x00"+b.Detail)
	})
	out.Unassessed = slices.Compact(out.Unassessed)
	return out, nil
}

// agentDetector holds the methods that both agent-step detectors share. They
// read the ci_job and ci_step nodes of the Bitbucket parser.
type agentDetector struct{}

// Version is the detector version.
func (agentDetector) Version() int { return 2 }

// Kinds lists the node kinds the detector reads.
func (agentDetector) Kinds() []string { return []string{model.KindCIJob, model.KindCIStep} }

// CheckParams validates the params: agent_clis, the name of a data list of
// "<program> <marker>" entries. Unknown keys are errors.
func (agentDetector) CheckParams(params map[string]any, lists DataLists) error {
	_, err := fetchParamsOf(params, lists)
	return err
}

// BitbucketBypass is the detector bitbucket_bypass of SCN-645: in a
// Bitbucket Pipelines step that calls an agent CLI, a call of an agent CLI
// with a flag that disables its permission checks (the bypass flags of
// SCN-605 and SCN-702, and --allowedTools with bare Bash).
type BitbucketBypass struct{ agentDetector }

// Name is the detector name used in rule files.
func (BitbucketBypass) Name() string { return "bitbucket_bypass" }

// Detect runs on one unit: one hit per command with a bypass flag, which a
// variable that the step sets may hold.
func (BitbucketBypass) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	table := cliBypasses()
	return runAgentSteps(ctx, in, func(s *agentStep, out *DetectOutput) {
		for _, l := range s.lines {
			if l.pipe.Kind() != model.KindNull {
				if reason := pipeUndecided(l.pipeVars, table); reason != "" {
					out.Unassessed = append(out.Unassessed, Unassessed{Path: s.file, Reason: reason, Detail: detailAgentPipe})
				}
				continue
			}
			for k, words := range l.args {
				flag := bypassOf(words, table)
				if flag == "" {
					if bypassUndecided(words, l.open[k], table) {
						out.Unassessed = append(out.Unassessed, Unassessed{Path: s.file, Reason: reasonUnsupported, Detail: detailBypassVariable})
					}
					continue
				}
				ev := s.evidence()
				ev["flag"], ev["repository_variables"] = bbString(flag), bbString(notAssessed)
				jobFacts(s.job, ev)
				out.Hits = append(out.Hits, DetectHit{Subject: l.at, Location: l.loc, Evidence: ev})
			}
		}
	})
}

const (
	detailBypassVariable = "a variable of an agent call may hold a bypass flag"
	detailAgentPipe      = "a pipe of the agent step may pass a bypass flag"
)

// pipeUndecided returns why the variables of a pipe leave the step not
// assessed, or "": one cannot be read (a text with a credential is redacted
// as a whole), or they hold a bypass flag of any agent CLI. What the pipe does
// with the flag is not in the file.
func pipeUndecided(vars model.Value, table map[string]bypass) string {
	var words []string
	reason := ""
	var walk func(v model.Value)
	walk = func(v model.Value) {
		if _, redacted := v.Secret(); redacted || v.IsUnknown() {
			reason = cmp.Or(reason, unjudged(v))
		}
		for _, m := range v.Members() {
			walk(m.Value)
		}
		for _, it := range v.Items() {
			walk(it)
		}
		text, _ := v.Str()
		words = append(words, strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t\r\n\"'\\;&|", r) })...)
	}
	walk(vars)
	// A "--" may end the options of another command.
	words = slices.DeleteFunc(words, func(w string) bool { return w == "--" })
	for prog, b := range table {
		call := []string{prog}
		if b.sub != "" {
			call = append(call, b.sub)
		}
		if bypassOf(append(call, words...), table) != "" {
			return cmp.Or(reason, reasonUnsupported)
		}
	}
	return reason
}

// bypassOf returns the bypass flag of an agent CLI call, as written, or "".
func bypassOf(words []string, table map[string]bypass) string {
	if len(words) == 0 {
		return ""
	}
	prog, args := path.Base(words[0]), words[1:]
	for k, a := range args {
		if a == "--" {
			break
		}
		name, val, has := strings.Cut(a, "=")
		if prog == "claude" && (name == "--allowedTools" || name == "--allowed-tools") {
			if !has && k+1 < len(args) {
				val = args[k+1]
			}
			if slices.ContainsFunc(strings.FieldsFunc(val, func(r rune) bool { return r == ',' || r == ' ' }),
				func(t string) bool { return t == "Bash" || t == "Bash(*)" }) {
				return name + " " + val
			}
		}
	}
	b, ok := table[prog]
	if !ok || (b.sub != "" && (len(args) == 0 || args[0] != b.sub)) {
		return ""
	}
	for k, a := range args {
		if a == "--" {
			break
		}
		if slices.Contains(b.flags, a) {
			return a
		}
		for _, p := range b.pairs {
			if a == p[0]+"="+p[1] {
				return a
			}
			if a == p[0] && k+1 < len(args) && args[k+1] == p[1] {
				return a + " " + p[1]
			}
		}
	}
	return ""
}

// jobFacts adds the oidc, deployment and runs_on evidence of the step: the
// file's value (deployment null when absent, runs_on a list of labels), or
// not_assessed when the value is not understood.
func jobFacts(job model.Value, ev map[string]model.Value) {
	na := bbString(notAssessed)
	ev["oidc"], ev["deployment"], ev["runs_on"] = na, na, na
	oidc, _ := job.Get("oidc")
	if b, ok := oidc.Bool(); ok {
		ev["oidc"] = model.NewBool(b, model.Loc{})
	}
	dep, _ := job.Get("deployment")
	if s, ok := dep.Str(); ok {
		ev["deployment"] = bbString(s)
	} else if dep.Kind() == model.KindNull {
		ev["deployment"] = model.NewNull(model.Loc{})
	}
	runs, _ := job.Get("runs_on")
	items := runs.Items()
	if _, ok := runs.Str(); ok {
		items = []model.Value{runs}
	} else if runs.Kind() != model.KindList && runs.Kind() != model.KindNull {
		return
	}
	labels := make([]model.Value, 0, len(items))
	for _, it := range items {
		s, ok := it.Str()
		if !ok {
			return
		}
		labels = append(labels, bbString(s))
	}
	ev["runs_on"] = model.NewList(labels, model.Loc{})
}

// BitbucketUnpinned is the detector bitbucket_unpinned of SCN-646: for a
// Bitbucket Pipelines step that calls an agent CLI, its image without a
// sha256 digest (or no image), a pipe of the step without a digest, and an
// install of an agent CLI or an install script piped into a shell without
// a version.
type BitbucketUnpinned struct{ agentDetector }

// Name is the detector name used in rule files.
func (BitbucketUnpinned) Name() string { return "bitbucket_unpinned" }

// Detect runs on one unit: one hit per image, pipe or install of an agent
// step that is not pinned.
func (BitbucketUnpinned) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	return runAgentSteps(ctx, in, func(s *agentStep, out *DetectOutput) {
		hit := func(at int, loc Location, kind string, ref model.Value, refKind string) {
			ev := s.evidence()
			ev["kind"], ev["reference"], ev["ref_kind"] = bbString(kind), ref, bbString(refKind)
			// Severity-only input; report.evidence deliberately excludes it.
			ev["accepted_owner"] = model.NewBool(kind == "pipe" && refKind == "tag" && acceptedOwner(in.Config, ref), model.Loc{})
			out.Hits = append(out.Hits, DetectHit{Subject: at, Location: loc, Evidence: ev})
		}
		id, _ := s.job.Get("id") // the image findings point at the step's key
		stepLoc := Location{Path: s.file, Line: id.Loc().Line}
		image, _ := s.job.Get("image")
		switch ref, ok := image.Str(); {
		case image.Kind() == model.KindNull:
			hit(s.jobAt, stepLoc, "image", model.NewNull(model.Loc{}), "default_image")
		case !ok:
			out.Unassessed = append(out.Unassessed, Unassessed{Path: s.file, Reason: unjudged(image), Detail: "the image of the agent step cannot be read"})
		case refKindOf(ref) != "digest":
			hit(s.jobAt, stepLoc, "image", bbString(ref), refKindOf(ref))
		}
		for _, l := range s.lines {
			if l.pipe.Kind() != model.KindNull {
				switch ref, ok := l.pipe.Str(); {
				case !ok:
					out.Unassessed = append(out.Unassessed, Unassessed{Path: s.file, Reason: unjudged(l.pipe), Detail: "a pipe of the agent step cannot be read"})
				case refKindOf(ref) != "digest":
					hit(l.at, l.loc, "pipe", bbString(ref), refKindOf(ref))
				}
				continue
			}
			for k, words := range l.words {
				var prev []string
				if k > 0 && l.cmds[k].piped {
					prev = l.words[k-1]
				}
				for _, ref := range unpinnedInstalls(words, prev) {
					hit(l.at, l.loc, "install", bbString(ref), "none")
				}
			}
		}
	})
}

// acceptedOwner reports a pipe reference whose account is an entry of
// accept_tag_pinning_for.
func acceptedOwner(config, ref model.Value) bool {
	s, _ := ref.Str()
	owner := circleRefOwner(s)
	return owner != "" && slices.ContainsFunc(ghaField(config, "accept_tag_pinning_for").Items(), func(v model.Value) bool {
		name, ok := v.Str()
		return ok && name == owner
	})
}

// refKindOf classifies an image or pipe reference as variable, digest, tag
// or none (no tag, latest, or an @ without a well-formed sha256 digest, which
// fixes nothing); a docker:// pipe is graded as an image.
func refKindOf(ref string) string {
	name := strings.TrimPrefix(ref, "docker://")
	_, tag, hasTag := strings.Cut(name[strings.LastIndex(name, "/")+1:], ":")
	switch {
	case strings.Contains(ref, "$"):
		return "variable"
	case pinnedByDigest(name):
		return "digest"
	case hasTag && tag != "" && tag != "latest" && !strings.Contains(name, "@"):
		return "tag"
	}
	return "none"
}

// unpinnedInstalls returns what a command installs without a version: the
// agent packages of an npm, pnpm, yarn, bun, pip, pipx or uv install, or the
// URL of an install script that a download pipes into a shell (prev is the
// command whose output the command reads).
func unpinnedInstalls(words, prev []string) []string {
	if len(words) == 0 {
		return nil
	}
	var pos []string
	for _, a := range words[1:] {
		if !strings.HasPrefix(a, "-") {
			pos = append(pos, a)
		}
	}
	var out []string
	switch path.Base(words[0]) {
	case "npm", "pnpm", "yarn", "bun":
		if len(pos) > 0 && pos[0] == "global" {
			pos = pos[1:]
		}
		if len(pos) == 0 || !slices.Contains([]string{"install", "i", "add"}, pos[0]) {
			return nil
		}
		for _, a := range pos[1:] {
			if a == "" {
				continue
			}
			name, version := a, ""
			if i := strings.Index(a[1:], "@"); i >= 0 {
				name, version = a[:i+1], a[i+2:]
			}
			if slices.Contains(agentPackages(), name) && !isVersion(version) {
				out = append(out, name)
			}
		}
	case "pip", "pip3", "pipx", "uv":
		if !slices.Contains(pos, "install") {
			return nil
		}
		for _, a := range pos {
			name, version, pinned := strings.Cut(a, "==")
			if slices.Contains(agentPackages(), name) && (!pinned || strings.Contains(version, "*")) {
				out = append(out, name)
			}
		}
	case "sh", "bash", "zsh":
		if len(prev) == 0 || !slices.Contains([]string{"curl", "wget"}, path.Base(prev[0])) {
			return nil
		}
		if i := slices.Index(words, "-s"); i >= 0 && i+1 < len(words) && isVersion(words[i+1]) {
			return nil
		}
		ref := strings.Join(prev, " ")
		if i := slices.IndexFunc(prev, func(w string) bool { return strings.Contains(w, "://") }); i >= 0 {
			ref = prev[i]
		}
		out = append(out, ref)
	}
	return out
}

// isVersion reports an exact version such as 1.0.58 or v1.2.3-beta.1: three
// numbers after an optional v. A dist-tag such as latest and a range such as
// 1, 1.2 or 1.x are no version.
func isVersion(s string) bool {
	s, build, hasBuild := strings.Cut(strings.TrimPrefix(s, "v"), "+")
	core, pre, hasPre := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	return len(parts) == 3 && circleNumeric(parts) &&
		(!hasBuild || validIdents(build, false)) && (!hasPre || validIdents(pre, false))
}
