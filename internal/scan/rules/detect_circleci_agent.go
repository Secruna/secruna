// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/classify"
)

// CircleCIBypass checks literal agent permission flags (SCN-655).
// The CircleCI reference remains UNVERIFIED; unresolved configuration is not assessed.
type CircleCIBypass struct{ agentDetector }

// Name is the detector name used in rule files.
func (CircleCIBypass) Name() string { return "circleci_bypass" }

// Kinds includes pipelines to preserve generated-configuration uncertainty.
func (CircleCIBypass) Kinds() []string {
	return []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep}
}

// Detect reuses the CI bypass flag table and bounded shell classifier.
func (CircleCIBypass) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	return runCircleAgents(ctx, in, func(c circleJob, _ int, lines []agentLine, out *DetectOutput) {
		for _, l := range lines {
			for _, words := range l.words {
				if flag := bypassOf(words, cliBypasses()); flag != "" {
					out.Hits = append(out.Hits, DetectHit{Subject: l.at, Location: l.loc, Evidence: map[string]model.Value{
						"file": bbString(c.file), "workflow": ghaField(c.root, "workflow"), "job": ghaField(c.root, "id"),
						"flag": bbString(flag), "contexts": ghaField(c.root, "contexts"),
						"resource_class": ghaField(c.root, "resource_class"), "project_variables": bbString(notAssessed),
					}})
				}
			}
		}
	})
}

func circleAgentUnknown(out *DetectOutput, file string) {
	out.Unassessed = append(out.Unassessed, Unassessed{
		Path: file, Reason: reasonUnsupported,
		Detail: "CircleCI configuration or agent command cannot be judged",
	})
}

func runCircleAgents(ctx context.Context, in DetectInput, hits func(circleJob, int, []agentLine, *DetectOutput)) (DetectOutput, error) {
	clis, err := fetchParamsOf(in.Params, in.Lists)
	if err != nil {
		return DetectOutput{}, err
	}
	var out DetectOutput
	var nodes []model.Node
	if in.Nodes != nil {
		nodes = in.Nodes.Nodes()
	}
	found := false
	for _, n := range nodes {
		if stringAt(n.Root(), "platform") != circleciPlatform {
			continue
		}
		found = true
		if n.Kind == model.KindCIPipeline || n.Kind == model.KindCIJob {
			if complete, ok := ghaField(n.Root(), "model_complete").Bool(); !ok || !complete {
				circleAgentUnknown(&out, n.File)
			}
		}
	}
	if !found {
		circleAgentUnknown(&out, "")
	}
	for _, c := range circleJobs(nodes) {
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		var lines []agentLine
		agent := false
		for _, i := range c.steps {
			n := nodes[i]
			run := ghaField(n.Root(), "run")
			raw, ok := run.Str()
			if !ok {
				if run.Kind() != model.KindNull {
					circleAgentUnknown(&out, c.file)
				}
				continue
			}
			if strings.Contains(raw, "<<") && strings.Contains(raw, ">>") {
				circleAgentUnknown(&out, c.file)
				continue // templates may change the shell syntax, command or flag
			}
			facts, err := classify.Facts(raw)
			if err != nil {
				circleAgentUnknown(&out, c.file)
				continue
			}
			l := agentLine{at: i, loc: lineLocation(n)}
			for k, seg := range facts.Segments {
				words := append([]string{seg.Program}, seg.Args...)
				piped := k > 0 && seg.Pipeline != 0 && seg.Pipeline == facts.Segments[k-1].Pipeline && seg.Stage == facts.Segments[k-1].Stage+1
				l.cmds = append(l.cmds, shellCommand{piped: piped})
				l.words = append(l.words, words)
				agent = agent || agentOf(words, clis) != ""
			}
			lines = append(lines, l)
		}
		if agent {
			at := slices.IndexFunc(nodes, func(n model.Node) bool {
				return n.Kind == model.KindCIJob && n.File == c.file &&
					stringAt(n.Root(), "id") == stringAt(c.root, "id") &&
					stringAt(n.Root(), "workflow") == stringAt(c.root, "workflow")
			})
			hits(c, at, lines, &out)
		}
	}
	slices.SortStableFunc(out.Hits, CompareHits)
	out.Hits = slices.CompactFunc(out.Hits, func(a, b DetectHit) bool { return CompareHits(a, b) == 0 })
	slices.SortFunc(out.Unassessed, func(a, b Unassessed) int { return strings.Compare(a.Path, b.Path) })
	out.Unassessed = slices.Compact(out.Unassessed)
	return out, nil
}

// CircleCIUnpinned checks image, orb and install references (SCN-656).
type CircleCIUnpinned struct{ CircleCIBypass }

// Name is the detector name used in rule files.
func (CircleCIUnpinned) Name() string { return "circleci_unpinned" }

// Detect checks only references used by a job with a visible agent call.
func (CircleCIUnpinned) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	return runCircleAgents(ctx, in, func(c circleJob, at int, lines []agentLine, out *DetectOutput) {
		hit := func(subject int, loc Location, kind, ref, refKind string, moving bool) {
			accepted := false
			if kind == "image" || kind == "service" || kind == "orb" {
				owner := circleRefOwner(ref)
				for _, v := range ghaField(in.Config, "accept_tag_pinning_for").Items() {
					name, known := v.Str()
					accepted = accepted || (known && owner != "" && name == owner)
				}
			}
			out.Hits = append(out.Hits, DetectHit{Subject: subject, Location: loc, Evidence: map[string]model.Value{
				"file": bbString(c.file), "job": ghaField(c.root, "id"), "kind": bbString(kind),
				"reference": bbString(ref), "ref_kind": bbString(refKind), "config_policy": bbString(notAssessed),
				// These two inputs select severity; report.evidence deliberately excludes them.
				"accepted_owner": model.NewBool(accepted, model.Loc{}), "moving": model.NewBool(moving, model.Loc{}),
			}})
		}
		loc := Location{Path: c.file, Line: ghaField(c.root, "id").Loc().Line}
		for _, r := range ghaField(c.root, "external_references").Items() {
			kind, ref := stringAt(r, "kind"), stringAt(r, "target")
			var refKind string
			moving := false
			switch {
			case kind == "image" || kind == "service":
				if stringAt(c.root, "executor_type") == "machine" {
					kind = "machine"
				}
				refKind = circleImageKind(ref, kind)
				moving = refKind == "none" || refKind == "moving"
			case strings.HasPrefix(kind, "orb_"):
				kind, ref = "orb", stringAt(r, "orb")
				if stringAt(r, "reason") == "inline_not_expanded" {
					continue
				}
				refKind, moving = circleOrbKind(ref)
			default:
				continue
			}
			switch refKind {
			case "digest", "full_version":
			case "":
				circleAgentUnknown(out, c.file)
			default:
				hit(at, loc, kind, ref, refKind, moving)
			}
		}
		if ghaField(c.root, "image").IsUnknown() {
			circleAgentUnknown(out, c.file)
		}
		for _, l := range lines {
			for k, words := range l.words {
				var prev []string
				if k > 0 && l.cmds[k].piped {
					prev = l.words[k-1]
				}
				for _, ref := range unpinnedInstalls(words, prev) {
					hit(l.at, l.loc, "install", ref, "none", true)
				}
			}
		}
	})
}

func circleRefOwner(ref string) string {
	if strings.Contains(ref, "://") {
		return ""
	}
	parts := strings.Split(ref, "/")
	if len(parts) < 2 {
		return ""
	}
	if strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost" {
		if len(parts) < 3 {
			return ""
		}
		return parts[0] + "/" + parts[1]
	}
	return parts[0]
}

func circleImageKind(ref, kind string) string {
	if ref == "" {
		return ""
	}
	if strings.Contains(ref, "<<") || strings.Contains(ref, "$") {
		return "" // unresolved parameters or variables may supply a fixed pin
	}
	if pinnedByDigest(ref) {
		return "digest"
	}
	_, tag, has := strings.Cut(ref[strings.LastIndex(ref, "/")+1:], ":")
	if kind == "machine" {
		if !has {
			tag = ref
		}
		if slices.Contains([]string{"current", "edge", "default"}, tag) {
			return "moving"
		}
		parts := strings.Split(tag, ".")
		if len(parts) == 3 && len(parts[0]) == 4 && len(parts[1]) == 2 && circleNumeric(parts) {
			return "full_version"
		}
		return ""
	}
	if has && tag != "" {
		return "tag"
	}
	return "none"
}

func circleOrbKind(ref string) (string, bool) {
	if strings.HasPrefix(ref, "https://") || strings.HasPrefix(ref, "http://") {
		return "url", true
	}
	if strings.Contains(ref, "<<") {
		return "", false
	}
	_, version, has := strings.Cut(ref, "@")
	if !has {
		return "", false
	}
	if version == "volatile" {
		return "volatile", true
	}
	if strings.HasPrefix(version, "dev:") {
		return "dev", true
	}
	parts := strings.Split(version, ".")
	if !circleNumeric(parts) {
		return "", false
	}
	switch len(parts) {
	case 3:
		return "full_version", false
	case 2:
		return "range", false
	case 1:
		return "range", true
	}
	return "", false
}

func circleNumeric(parts []string) bool {
	for _, p := range parts {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return false
		}
	}
	return true
}
