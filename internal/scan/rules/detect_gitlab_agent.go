// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/classify"
)

// The details of the unassessed records of gitlab_agent_bypass and
// gitlab_agent_unpinned (fixed text, SEC-4).
const (
	detailGitLabArgument     = "an argument of an agent call is not resolved in the file"
	detailGitLabDefaultImage = "the image of an agent job is the runner's default, which is not in the file"
	detailGitLabJobImage     = "the image of an agent job is not resolved"
)

// GitLabAgentBypass is the detector gitlab_agent_bypass of SCN-625, the
// GitLab mirror of SCN-605: a script, before_script or after_script line of
// a GitLab CI job that starts an agent CLI, by its name or through a package
// runner, with a flag of the data list bypass_flags (the pattern bypass_flag
// of SCN-605 and SCN-702), or claude with --allowedTools or --allowed-tools
// that allows bare Bash or Bash(*). Variables of the file are expanded. A
// line that cannot be read or parsed, an argument that the file does not
// resolve, and a pipeline with an include that is not resolved, are not
// assessed.
type GitLabAgentBypass struct{ gitlabDetector }

// Name is the detector name used in rule files.
func (GitLabAgentBypass) Name() string { return "gitlab_agent_bypass" }

// Detect reports each agent whose permission checks a line of a GitLab job
// disables, once per line, at that line.
func (d GitLabAgentBypass) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	table := cliBypasses()
	return d.detect(ctx, in, func(g gitlabJob, nodes []model.Node, _ []agentCLI, out *DetectOutput) {
		skip := func(reason, detail string) {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: g.file, Reason: reason, Detail: detail})
		}
		vars := g.literalVars(nodes)
		for _, i := range g.steps {
			run := ghaField(nodes[i].Root(), "run")
			text, ok := run.Str()
			if !ok {
				if run.Kind() != model.KindNull {
					skip(reasonUnsupported, detailGitLabLine)
				}
				continue
			}
			agents, open, err := bypassAgents(text, vars, table)
			if err != nil {
				skip(reasonUnparsed, detailGitLabLine)
				continue
			}
			if open {
				skip(reasonUnsupported, detailGitLabArgument)
			}
			for _, agent := range agents {
				out.Hits = append(out.Hits, DetectHit{
					Subject:  i,
					Location: lineLocation(nodes[i]),
					Evidence: map[string]model.Value{
						"file":          ghaString(nodes[i].File),
						"job":           ghaString(stringAt(g.root, "id")),
						"agent":         ghaString(agent),
						"flag_or_input": ghaString(text),
						"sources":       g.sources(),
					},
				})
			}
		}
	})
}

// literalVars returns the variables of the job with a literal value in the
// file. A value that names another variable, and a variable that a line of
// the job assigns again, is left out: its value is not known.
func (g gitlabJob) literalVars(nodes []model.Node) map[string]string {
	env, _ := ghaField(g.root, "reachable_variables").Get("env")
	vars := map[string]string{}
	for _, m := range env.Members() {
		if s, ok := m.Value.Str(); ok && !strings.Contains(s, "$") {
			vars[m.Key] = s
		} else {
			delete(vars, m.Key) // a job variable hides the global one
		}
	}
	for _, i := range g.steps {
		text, _ := ghaField(nodes[i].Root(), "run").Str()
		for _, w := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t\n;&|(", r) }) {
			if name, _, ok := strings.Cut(w, "="); ok {
				delete(vars, name)
			}
		}
	}
	return vars
}

// bypassAgents returns the agent CLIs that the line starts with their
// permission checks disabled, sorted and unique. open means that an argument
// of another agent call is not known. The error means the line was not
// assessed.
func bypassAgents(text string, vars map[string]string, table map[string]bypass) (agents []string, open bool, err error) {
	text, err = slashWindowsPaths(text)
	if err != nil {
		return nil, false, err
	}
	facts, err := classify.Facts(text)
	if err != nil {
		return nil, false, fmt.Errorf("agent call: %w", err)
	}
	for _, seg := range facts.Segments {
		words := runnerCall(append([]string{seg.Program}, seg.Args...))
		call := classify.SegmentFacts{Program: words[0]}
		b, ok := table[program(call)]
		if !ok {
			continue
		}
		var unknown bool
		call.Args, unknown = expandArgs(text, words[1:], vars, b)
		call.Flags = optionsOf(call.Args)
		switch {
		case bypassFlag(call) || (program(call) == "claude" && allowsAllBash(call.Args)):
			agents = append(agents, call.Program)
		case unknown:
			open = true
		}
	}
	slices.Sort(agents)
	return slices.Compact(agents), open, nil
}

// expandArgs replaces the variables of an agent call's arguments by their
// values; an unquoted value is split into words. open reports an argument
// that may hold a bypass flag and is not known: an unquoted variable or
// substitution, or one in the value of an option that sets permissions.
// Variables that GitLab sets are not flags; a contributor's text in them is
// the subject of SCN-624.
func expandArgs(text string, args []string, vars map[string]string, b bypass) (out []string, open bool) {
	unknown := func(name string) bool {
		_, ok := vars[name]
		return !ok && !gitlabPredefined(name)
	}
	list, read := false, 0 // list: the words of out up to read end in a tool list
	for _, a := range args {
		for ; read < len(out); read++ {
			if strings.HasPrefix(out[read], "-") {
				list = opensToolList(out[read])
			}
		}
		split := !quotedIn(text, a)
		option, _, assigned := strings.Cut(a, "=")
		if !assigned && len(out) > 0 {
			option = out[len(out)-1]
		}
		sets := (list && !strings.HasPrefix(a, "-")) || opensToolList(option) ||
			slices.ContainsFunc(b.pairs, func(p [2]string) bool { return p[0] == option })
		if strings.HasPrefix(a, "$(") || strings.HasPrefix(a, "`") {
			open = open || split || sets
		}
		whole := false
		value := shell().varRef.ReplaceAllStringFunc(a, func(ref string) string {
			name := strings.Trim(ref, "${}")
			whole = ref == a
			if unknown(name) {
				open = open || sets || (whole && split)
			}
			return cmp.Or(vars[name], ref)
		})
		if whole && split {
			out = append(out, strings.Fields(value)...)
		} else {
			out = append(out, value)
		}
	}
	return out, open
}

// quotedIn reports whether each expansion in text that starts like the word
// has a quote before it. The classified words no longer have their quotes.
func quotedIn(text, word string) bool {
	if !strings.Contains(text, word) {
		word = word[:min(2, len(word))]
	}
	n := strings.Count(text, word)
	return n > 0 && n == strings.Count(text, `"`+word)+strings.Count(text, "'"+word)
}

// optionsOf returns the option words of args up to "--", without the value
// of --name=value.
func optionsOf(args []string) []string {
	var out []string
	for _, a := range args {
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "--") {
			a, _, _ = strings.Cut(a, "=")
		}
		if strings.HasPrefix(a, "-") {
			out = append(out, a)
		}
	}
	return out
}

// packageCLIs maps known agent packages to the programs they install.
func packageCLIs() map[string]string {
	return map[string]string{
		"@anthropic-ai/claude-code": "claude", "@openai/codex": "codex", "@google/gemini-cli": "gemini",
		"@github/copilot": "copilot", "@sourcegraph/amp": "amp", "opencode-ai": "opencode", "aider-chat": "aider",
	}
}

// runnerValueOptions are the options of the package runners that take the
// next word.
func runnerValueOptions() []string {
	return []string{"-p", "--package", "--registry", "--cache", "--from", "--with", "--python", "--spec"}
}

// runnerCall returns the call that a package runner of the data list
// package_runners starts (npx -y @openai/codex@1.0.0 exec is codex exec);
// other words are returned as they are.
func runnerCall(words []string) []string {
	if args, ok := packageRunnerArgs(words); ok {
		for k := 0; k < len(args); k++ {
			w := args[k]
			switch {
			case slices.Contains(runnerValueOptions(), w):
				k++
			case w == "" || strings.HasPrefix(w, "-"):
			default:
				name, _, _ := strings.Cut(w, "==")
				if i := strings.LastIndex(name, "@"); i > 0 {
					name = name[:i]
				}
				return append([]string{cmp.Or(packageCLIs()[name], name)}, args[k+1:]...)
			}
		}
	}
	return words
}

// packageRunnerArgs returns the arguments after a known package runner.
func packageRunnerArgs(words []string) ([]string, bool) {
	if len(words) > 2 && path.Base(words[0]) == "bun" && words[1] == "x" {
		return words[2:], true
	}
	for _, runner := range BuiltinListValues("package_runners") {
		r := strings.Fields(runner)
		if len(words) <= len(r) || path.Base(words[0]) != r[0] || !slices.Equal(words[1:len(r)], r[1:]) {
			continue
		}
		return words[len(r):], true
	}
	return nil, false
}

// opensToolList reports whether the word is the option of claude that takes
// the words up to the next option as allowed tools.
func opensToolList(word string) bool {
	return word == "--allowedTools" || word == "--allowed-tools"
}

// allowsAllBash reports whether the arguments of claude allow bare Bash or
// Bash(*) through --allowedTools or --allowed-tools (catalogue SCN-605), in
// the value after "=" or in any word up to the next option.
func allowsAllBash(args []string) bool {
	list := false
	for _, a := range args {
		value := a
		if strings.HasPrefix(a, "-") {
			list = opensToolList(a)
			name, assigned, _ := strings.Cut(a, "=")
			if !opensToolList(name) {
				continue
			}
			value = assigned
		} else if !list {
			continue
		}
		for _, tool := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' }) {
			if tool == "Bash" || tool == "Bash(*)" {
				return true
			}
		}
	}
	return false
}

// GitLabAgentUnpinned is the detector gitlab_agent_unpinned of SCN-626, the
// GitLab mirror of SCN-606: for a GitLab CI job that calls an agent CLI, by
// its name or through a package runner, its image when it has no digest, and
// each project, remote or component include of its pipeline without a commit
// or integrity pin, once per pipeline at its first agent job. include:template
// follows the instance and cannot be pinned; services are not checked. An
// agent job without a resolved image, and a pipeline with an include that is
// not resolved, are not assessed.
type GitLabAgentUnpinned struct{ gitlabDetector }

// Name is the detector name used in rule files.
func (GitLabAgentUnpinned) Name() string { return "gitlab_agent_unpinned" }

// Detect reports each mutable reference of the agent jobs at the job.
func (d GitLabAgentUnpinned) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	included := map[int]bool{} // pipelines whose includes are reported
	return d.detect(ctx, in, func(g gitlabJob, nodes []model.Node, clis []agentCLI, out *DetectOutput) {
		agent, unread := g.firstCall(nodes, func(words []string) string { return agentOf(runnerCall(words), clis) })
		if agent == "" {
			if unread {
				out.Unassessed = append(out.Unassessed, Unassessed{Path: g.file, Reason: reasonUnsupported, Detail: detailGitLabLine})
			}
			return
		}
		var refs []model.Value
		hasImage := false
		for _, r := range ghaField(g.root, "external_references").Items() {
			if stringAt(r, "kind") == "image" {
				hasImage = true
				refs = append(refs, r)
			}
		}
		if !hasImage {
			detail := detailGitLabJobImage
			if done, ok := ghaField(g.root, "model_complete").Bool(); ok && done {
				detail = detailGitLabDefaultImage
			}
			out.Unassessed = append(out.Unassessed, Unassessed{Path: g.file, Reason: reasonUnsupported, Detail: detail})
		}
		if !included[g.pipelineAt] {
			included[g.pipelineAt] = true
			refs = append(refs, ghaField(g.pipeline, "external_references").Items()...)
		}
		id, _ := g.root.Get("id")
		seen := map[string]bool{}
		for _, r := range refs {
			kind, pin := stringAt(r, "kind"), pinOf(r)
			if kind == "template" || pin == model.CIPinDigest || pin == model.CIPinCommit {
				continue
			}
			reference := stringAt(r, "target")
			if kind == "project" {
				reference = stringAt(r, "project")
			}
			ref := ghaField(r, "ref")
			if ref.Kind() != model.KindString {
				ref = model.NewNull(model.Loc{})
			}
			refText, _ := ref.Str()
			key := kind + "\x00" + reference + "\x00" + refText
			if seen[key] {
				continue
			}
			seen[key] = true
			out.Hits = append(out.Hits, DetectHit{
				Subject:  g.at,
				Location: Location{Path: g.file, Line: id.Loc().Line},
				Evidence: map[string]model.Value{
					"file":      ghaString(g.file),
					"job":       ghaString(stringAt(g.root, "id")),
					"kind":      ghaString(kind),
					"reference": ghaString(reference),
					"ref":       ref,
					"pin":       ghaString(pin),
				},
			})
		}
	})
}

// pinOf is the pin of a CI reference; a pin the parser could not classify
// (a reference built from a variable) is "unknown".
func pinOf(r model.Value) string {
	v := ghaField(r, "pin")
	if s, ok := v.Str(); ok {
		return s
	}
	return "unknown"
}
