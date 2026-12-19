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

// AzureBypass checks literal permission bypass flags in Azure agent steps.
// Platform semantics remain UNVERIFIED; the rule is experimental.
type AzureBypass struct{ agentDetector }

// Name is the detector name used in rule files.
func (AzureBypass) Name() string { return "azure_bypass" }

// Kinds includes pipeline completeness and source trigger facts.
func (AzureBypass) Kinds() []string {
	return []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep}
}

// Detect uses the shared CI CLI flag classifier.
func (AzureBypass) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	return azureAgents(ctx, in, func(job, pipeline model.Value, _ int, steps []int, lines []agentLine, nodes []model.Node, out *DetectOutput) {
		persisted := model.NewBool(false, model.Loc{})
		for _, i := range steps {
			root := nodes[i].Root()
			if stringAt(model.NewMap(nodes[i].Fields, model.Loc{}), "kind") == "checkout" {
				v := ghaField(root, "persist_credentials")
				if yes, _ := v.Bool(); yes {
					persisted = v
				} else if v.IsUnknown() {
					persisted = v
				}
			}
			for _, l := range lines {
				if l.at != i {
					continue
				}
				for _, words := range l.words {
					flag := bypassOf(words, cliBypasses())
					if flag == "" {
						continue
					}
					token := persisted
					env := ghaField(root, "env")
					names := []model.Value{}
					for _, m := range env.Members() {
						value, known := m.Value.Str()
						_, secret := m.Value.Secret()
						if m.Key == "SYSTEM_ACCESSTOKEN" {
							if value == "$(System.AccessToken)" {
								token = model.NewBool(true, model.Loc{})
							} else if !known || strings.Contains(value, "$") {
								token = model.NewUnknown(reasonUnsupported, m.Value.Loc())
							}
						}
						if m.Key != "ANTHROPIC_API_KEY" && m.Key != "OPENAI_API_KEY" && m.Key != "SYSTEM_ACCESSTOKEN" && (!known || strings.Contains(value, "$(") || strings.Contains(value, "${{") || secret) {
							names = append(names, bbString(m.Key))
						}
					}
					if strings.Contains(stringAt(root, "script"), "$(System.AccessToken)") {
						token = model.NewBool(true, model.Loc{})
					}
					if env.IsUnknown() {
						token = model.NewUnknown(reasonUnsupported, env.Loc())
						azureUnknown(out, nodes[i].File)
					}
					if token.IsUnknown() {
						azureUnknown(out, nodes[i].File)
					}
					envNames := model.NewList(names, model.Loc{})
					if env.IsUnknown() {
						envNames = env
					}
					out.Hits = append(out.Hits, DetectHit{Subject: i, Location: l.loc, Evidence: map[string]model.Value{
						"file": bbString(l.loc.Path), "job": ghaField(job, "id"), "flag": bbString(flag),
						"pr_trigger": ghaField(pipeline, "pr_trigger"), "webhooks": ghaField(pipeline, "webhooks"),
						"token_to_agent": token, "env_secrets": envNames, "agent_kind": bbString(notAssessed),
					}})
				}
			}
		}
	})
}

func azureUnknown(out *DetectOutput, file string) {
	out.Unassessed = append(out.Unassessed, Unassessed{Path: file, Reason: reasonUnsupported, Detail: "Azure pipeline configuration or command cannot be judged"})
}

func azureLocation(n model.Node) Location {
	file := stringAt(n.Root(), "source_file")
	if file == "" {
		file = n.File
	}
	return Location{Path: file, Line: ghaField(n.Root(), "position").Loc().Line}
}

// azureAgents joins jobs and steps by pipeline and parser-assigned job identity.
func azureAgents(ctx context.Context, in DetectInput, hit func(model.Value, model.Value, int, []int, []agentLine, []model.Node, *DetectOutput)) (DetectOutput, error) {
	clis, err := fetchParamsOf(in.Params, in.Lists)
	if err != nil {
		return DetectOutput{}, err
	}
	var out DetectOutput
	var nodes []model.Node
	if in.Nodes != nil {
		nodes = in.Nodes.Nodes()
	}
	pipelines := map[string]model.Value{}
	type jobKey struct {
		file  string
		index int64
	}
	stepGroups := map[jobKey][]int{}
	for i, n := range nodes {
		if n.Kind == model.KindCIStep && stringAt(n.Root(), "platform") == azurePlatform {
			if id, ok := ghaField(n.Root(), "job_index").Int(); ok {
				key := jobKey{n.File, id}
				stepGroups[key] = append(stepGroups[key], i)
			} else {
				azureUnknown(&out, n.File)
			}
		}
	}
	for _, n := range nodes {
		if n.Kind == model.KindCIPipeline && stringAt(n.Root(), "platform") == azurePlatform {
			pipelines[n.File] = n.Root()
			if complete, ok := ghaField(n.Root(), "model_complete").Bool(); !ok || !complete {
				azureUnknown(&out, n.File)
			}
		}
	}
	if len(pipelines) == 0 {
		azureUnknown(&out, "")
	}
	for at, n := range nodes {
		if n.Kind != model.KindCIJob || stringAt(n.Root(), "platform") != azurePlatform {
			continue
		}
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		id, ok := ghaField(n.Root(), "job_index").Int()
		if !ok {
			azureUnknown(&out, n.File)
			continue
		}
		steps := stepGroups[jobKey{n.File, id}]
		var lines []agentLine
		agent := false
		for _, i := range steps {
			root := nodes[i].Root()
			script := ghaField(root, "script")
			if stringAt(model.NewMap(nodes[i].Fields, model.Loc{}), "kind") == "task" {
				task := stringAt(root, "task") + "@" + stringAt(root, "task_major")
				switch task {
				case "Bash@3", "CmdLine@2", "PowerShell@2", "AzureCLI@2":
					if script.Kind() == model.KindNull {
						azureUnknown(&out, n.File)
						continue
					}
				case "Npm@1":
					cmd := ghaField(root, "npm_command")
					switch value, _ := cmd.Str(); value {
					case "custom":
						script = ghaField(root, "npm_custom_command")
						if s, ok := script.Str(); ok {
							script = bbString("npm " + s)
						}
					case "", "install", "ci", "publish":
						if cmd.IsUnknown() {
							azureUnknown(&out, n.File)
						}
						continue
					default:
						azureUnknown(&out, n.File)
						continue
					}
				default:
					azureUnknown(&out, n.File)
					continue
				}
			}
			raw, ok := script.Str()
			if !ok {
				if script.Kind() != model.KindNull {
					azureUnknown(&out, n.File)
				}
				continue
			}
			// Azure substitutions can supply syntax or whole commands. Token macros
			// in an otherwise literal call are retained as credential evidence.
			classified := strings.ReplaceAll(raw, "$(System.AccessToken)", "TOKEN_REFERENCE")
			if strings.Contains(classified, "$(") || strings.Contains(classified, "${{") || strings.Contains(classified, "$[") {
				azureUnknown(&out, n.File)
				continue
			}
			facts, err := classify.Facts(classified)
			if err != nil {
				azureUnknown(&out, n.File)
				continue
			}
			l := agentLine{at: i, loc: azureLocation(nodes[i])}
			for k, seg := range facts.Segments {
				words := append([]string{seg.Program}, seg.Args...)
				piped := k > 0 && seg.Pipeline != 0 && seg.Pipeline == facts.Segments[k-1].Pipeline && seg.Stage == facts.Segments[k-1].Stage+1
				l.cmds = append(l.cmds, shellCommand{piped: piped})
				l.words = append(l.words, words)
				agent = agent || agentOf(words, clis) != "" || bypassOf(words, cliBypasses()) != ""
			}
			lines = append(lines, l)
		}
		if agent {
			if ghaField(pipelines[n.File], "pr_trigger").IsUnknown() || ghaField(pipelines[n.File], "webhooks").IsUnknown() {
				azureUnknown(&out, n.File)
			}
			hit(n.Root(), pipelines[n.File], at, steps, lines, nodes, &out)
		}
	}
	slices.SortStableFunc(out.Hits, CompareHits)
	slices.SortFunc(out.Unassessed, func(a, b Unassessed) int { return strings.Compare(a.Path, b.Path) })
	out.Unassessed = slices.Compact(out.Unassessed)
	return out, nil
}

// AzureUnpinned checks agent job images, services, installs and remote templates.
type AzureUnpinned struct{ AzureBypass }

// Name is the detector name used in rule files.
func (AzureUnpinned) Name() string { return "azure_unpinned" }

// Detect reuses CI install detection and classifies Azure repository refs.
func (AzureUnpinned) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	return azureAgents(ctx, in, func(job, pipeline model.Value, at int, _ []int, lines []agentLine, nodes []model.Node, out *DetectOutput) {
		hit := func(subject int, kind, ref, refKind, owner string) {
			accepted := false
			if refKind == "tag" {
				for _, v := range ghaField(in.Config, "accept_tag_pinning_for").Items() {
					s, ok := v.Str()
					accepted = accepted || (ok && owner != "" && s == owner)
				}
			}
			loc := azureLocation(nodes[subject])
			out.Hits = append(out.Hits, DetectHit{Subject: subject, Location: loc, Evidence: map[string]model.Value{
				"file": bbString(loc.Path), "job": ghaField(job, "id"), "kind": bbString(kind), "reference": bbString(ref), "ref_kind": bbString(refKind),
				// Severity-only input; report.evidence deliberately excludes it.
				"accepted_owner": model.NewBool(accepted, model.Loc{}),
			}})
		}
		refs := slices.Concat(ghaField(job, "external_references").Items(), ghaField(pipeline, "external_references").Items())
		// A runtime-expression image keeps its reference and is graded as
		// ref_kind variable; only an image without a reference is unknown.
		if ghaField(job, "image").IsUnknown() && !slices.ContainsFunc(ghaField(job, "external_references").Items(), func(r model.Value) bool {
			return stringAt(r, "kind") == "image"
		}) {
			azureUnknown(out, nodes[at].File)
		}
		for _, r := range refs {
			kind, ref := stringAt(r, "kind"), stringAt(r, "target")
			switch kind {
			case "image", "service":
				// Pipeline resources are declarations, not necessarily used by this job.
				if stringAt(r, "alias") != "" {
					continue
				}
				refKind := azureImageKind(ref)
				if refKind == "digest" {
					continue
				}
				if refKind == "" {
					azureUnknown(out, nodes[at].File)
					continue
				}
				hit(at, kind, ref, refKind, circleRefOwner(ref))
			case "template":
				if stringAt(r, "reason") != "remote" {
					continue
				}
				refKind := azureTemplateKind(ghaField(r, "ref"))
				if refKind == "sha" {
					continue
				}
				hit(at, kind, ref, refKind, circleRefOwner(stringAt(r, "repository")))
			}
		}
		for _, l := range lines {
			for k, words := range l.words {
				var prev []string
				if k > 0 && l.cmds[k].piped {
					prev = l.words[k-1]
				}
				for _, ref := range azureInstalls(words, prev) {
					hit(l.at, "install", ref, "none", "")
				}
			}
		}
	})
}

func azureImageKind(ref string) string {
	if strings.Contains(ref, "$") {
		return "variable"
	}
	// The catalogue treats every explicit tag, including latest, as medium.
	return circleImageKind(ref, "image")
}

func azureTemplateKind(ref model.Value) string {
	if ref.Kind() == model.KindNull {
		return "none"
	}
	s, ok := ref.Str()
	if !ok || strings.Contains(s, "$") {
		return "variable"
	}
	if len(s) == 40 && strings.Trim(s, "0123456789abcdefABCDEF") == "" {
		return "sha"
	}
	if strings.HasPrefix(s, "refs/tags/") {
		return "tag"
	}
	return "branch"
}

// azureInstalls retains the shared package list while rejecting moving ranges
// that the older install classifier treats as versions by their numeric prefix.
func azureInstalls(words, prev []string) []string {
	words = slices.Clone(words)
	for i, word := range words {
		at := strings.LastIndex(word, "@")
		if at > 0 && !azureExactVersion(word[at+1:]) {
			words[i] = word[:at]
		}
	}
	return unpinnedInstalls(words, prev)
}

func azureExactVersion(s string) bool {
	s = strings.TrimPrefix(s, "v")
	core, suffix, _ := strings.Cut(s, "-")
	core, build, _ := strings.Cut(core, "+")
	if strings.ContainsAny(suffix+build, " *|~^<>=") {
		return false
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return false
		}
	}
	return true
}
