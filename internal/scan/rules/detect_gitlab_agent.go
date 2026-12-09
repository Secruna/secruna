// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"path"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// The details of the unassessed records of gitlab_agent_unpinned (fixed
// text, SEC-4).
const (
	detailGitLabDefaultImage = "the image of an agent job is the runner's default, which is not in the file"
	detailGitLabJobImage     = "the image of an agent job is not resolved"
)

// GitLabAgentBypass is the detector gitlab_agent_bypass of SCN-625, the
// GitLab mirror of SCN-605: a script, before_script or after_script line of
// a GitLab CI job that starts an agent CLI with a flag of the data list
// bypass_flags (the pattern bypass_flag of SCN-605 and SCN-702), or claude
// with --allowedTools or --allowed-tools that allows bare Bash or Bash(*).
// A line that cannot be read or parsed, and a pipeline with an include that
// is not resolved, are not assessed.
type GitLabAgentBypass struct{ gitlabDetector }

// Name is the detector name used in rule files.
func (GitLabAgentBypass) Name() string { return "gitlab_agent_bypass" }

// Detect reports each line of each GitLab job that disables the permission
// checks of an agent, at that line.
func (d GitLabAgentBypass) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	return d.detect(ctx, in, func(g gitlabJob, nodes []model.Node, _ []agentCLI, out *DetectOutput) {
		for _, i := range g.steps {
			run := ghaField(nodes[i].Root(), "run")
			text, ok := run.Str()
			if !ok {
				if run.Kind() != model.KindNull {
					out.Unassessed = append(out.Unassessed, Unassessed{Path: g.file, Reason: reasonUnsupported, Detail: detailGitLabLine})
				}
				continue
			}
			agent, err := bypassAgent(text)
			if err != nil {
				out.Unassessed = append(out.Unassessed, Unassessed{Path: g.file, Reason: reasonUnparsed, Detail: detailGitLabLine})
				continue
			}
			if agent == "" {
				continue
			}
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
	})
}

// bypassAgent returns the program of the first agent CLI that the line
// starts with its permission checks disabled, or "". The error means the
// line was not assessed.
func bypassAgent(text string) (string, error) {
	matches, err := DangerousPatterns(text)
	if err != nil {
		return "", err
	}
	for _, m := range matches {
		if m.Pattern == PatternBypassFlag {
			return m.Program, nil
		}
	}
	for _, seg := range shellSegments(text) {
		words := shellWords(seg)
		for len(words) > 0 && shell().assign.MatchString(words[0]) {
			words = words[1:]
		}
		if len(words) > 0 && path.Base(words[0]) == "claude" && allowsAllBash(words[1:]) {
			return "claude", nil
		}
	}
	return "", nil
}

// allowsAllBash reports whether the arguments of claude allow bare Bash or
// Bash(*) through --allowedTools or --allowed-tools (catalogue SCN-605).
func allowsAllBash(args []string) bool {
	for k, a := range args {
		name, value, eq := strings.Cut(a, "=")
		if name != "--allowedTools" && name != "--allowed-tools" {
			continue
		}
		if !eq {
			if k+1 >= len(args) {
				continue
			}
			value = args[k+1]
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
// GitLab mirror of SCN-606: for a GitLab CI job that calls an agent CLI, its
// image when it has no digest, and each project, remote or component
// include of its pipeline without a commit or integrity pin. include:template
// follows the instance and cannot be pinned; services are not checked. An
// agent job without a resolved image, and a pipeline with an include that is
// not resolved, are not assessed.
type GitLabAgentUnpinned struct{ gitlabDetector }

// Name is the detector name used in rule files.
func (GitLabAgentUnpinned) Name() string { return "gitlab_agent_unpinned" }

// Detect reports each mutable reference of each agent job at the job.
func (d GitLabAgentUnpinned) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	return d.detect(ctx, in, func(g gitlabJob, nodes []model.Node, clis []agentCLI, out *DetectOutput) {
		_, agent, unread := g.agentCall(nodes, clis)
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
		refs = append(refs, ghaField(g.pipeline, "external_references").Items()...)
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
