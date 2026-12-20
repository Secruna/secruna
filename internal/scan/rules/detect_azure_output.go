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

// azureLogging checks the Azure logging-command channel. Platform behaviour
// remains UNVERIFIED; log visibility cannot be assessed from pipeline YAML.
type azureLogging struct{ agentDetector }

func (azureLogging) Name() string { return "azure_logging_commands" }
func (azureLogging) Kinds() []string {
	return []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep}
}

type (
	azureOutputKey struct {
		file, id string
		index    int64
	}
	azureOutputJob struct {
		steps, agents []int
		names         []string
		token         bool
		persist       []int64
	}
)

func (azureLogging) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	if err := ctx.Err(); err != nil {
		return DetectOutput{}, err
	}
	clis, err := fetchParamsOf(in.Params, in.Lists)
	if err != nil {
		return DetectOutput{}, err
	}
	var out DetectOutput
	unknown := func(file string) {
		out.Unassessed = append(out.Unassessed, Unassessed{Path: file, Reason: reasonUnparsed})
	}
	var nodes []model.Node
	if in.Nodes != nil {
		nodes = in.Nodes.Nodes()
	}
	jobs := map[azureOutputKey]*azureOutputJob{}
	var order []azureOutputKey
	for i, n := range nodes {
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		r := model.NewMap(n.Fields, model.Loc{})
		if stringAt(r, "platform") != "azure-pipelines" {
			continue
		}
		if n.Kind == model.KindCIPipeline && ghaField(r, "external_references").Len() > 0 {
			unknown(n.File)
		}
		if n.Kind != model.KindCIStep {
			continue
		}
		job := ghaField(r, "job")
		id, known := job.Str()
		if !known && job.Kind() != model.KindNull {
			unknown(n.File)
			continue
		}
		jobIndex, ok := ghaField(r, "job_index").Int()
		if !ok {
			unknown(n.File)
			continue
		}
		key := azureOutputKey{n.File, id, jobIndex}
		j := jobs[key]
		if j == nil {
			j = &azureOutputJob{}
			jobs[key] = j
			order = append(order, key)
		}
		j.steps = append(j.steps, i)
		if stringAt(r, "kind") == "checkout" {
			v, status := r.Get("persist_credentials")
			if status != model.StatusAbsent {
				persist, ok := v.Bool()
				if !ok {
					unknown(n.File)
				}
				if persist {
					index, _ := ghaField(r, "index").Int()
					j.persist = append(j.persist, index)
				}
			}
		}
	}
	if len(order) == 0 {
		unknown("")
	}
	for _, key := range order {
		j := jobs[key]
		for _, i := range j.steps {
			if err := ctx.Err(); err != nil {
				return DetectOutput{}, err
			}
			n, agent := nodes[i], false
			r := model.NewMap(n.Fields, model.Loc{})
			if azureScriptStep(r) {
				raw, ok := ghaField(r, "script").Str()
				if !ok || len(raw) > MaxMatchInput || strings.Contains(raw, "${{") || strings.Contains(raw, "$[") {
					unknown(n.File)
				} else if facts, err := classify.Facts(raw); err != nil {
					unknown(n.File)
				} else {
					for _, seg := range facts.Segments {
						if seg.Program == classify.ProgramDynamic || slices.ContainsFunc([]string{".sh", ".ps1", ".cmd", ".bat"}, func(ext string) bool { return strings.HasSuffix(seg.Program, ext) }) {
							unknown(n.File) // the called program may hide an agent invocation
						}
						agent = agent || agentOf(append([]string{seg.Program}, seg.Args...), clis) != ""
					}
					if agent {
						j.agents = append(j.agents, i)
						j.token = j.token || strings.Contains(raw, "$(System.AccessToken)")
						index, _ := ghaField(r, "index").Int()
						j.token = j.token || slices.ContainsFunc(j.persist, func(p int64) bool { return p < index })
					}
				}
			} else if kind := stringAt(r, "kind"); kind == "" || kind == "task" {
				unknown(n.File)
			}
			env := ghaField(r, "env")
			if env.IsUnknown() {
				unknown(n.File)
			}
			for _, m := range env.Members() {
				value, ok := m.Value.Str()
				if !ok {
					unknown(n.File)
					continue
				}
				if agent && m.Key == "SYSTEM_ACCESSTOKEN" && value == "$(System.AccessToken)" {
					j.token = true
					continue
				}
				if agent && (m.Key == "OPENAI_API_KEY" || m.Key == "ANTHROPIC_API_KEY") {
					continue
				}
				if strings.Contains(value, "$(") || strings.Contains(value, "${{") || strings.Contains(value, "$[") {
					j.names = append(j.names, m.Key)
				}
			}
		}
		slices.Sort(j.names)
		for _, i := range j.agents {
			n := nodes[i]
			r := model.NewMap(n.Fields, model.Loc{})
			restricted, status := r.Get("commands_restricted")
			if status != model.StatusAbsent {
				v, ok := restricted.Bool()
				if !ok {
					unknown(n.File)
					continue
				}
				if v {
					continue
				}
			}
			if !j.token && len(j.names) == 0 {
				continue
			}
			file := stringAt(r, "source_file")
			if file == "" {
				file = n.File
			}
			index := ghaField(r, "index")
			out.Hits = append(out.Hits, DetectHit{Subject: i, Location: Location{Path: file, Line: index.Loc().Line}, Evidence: map[string]model.Value{
				"file": ghaString(file), "job": ghaString(key.id), "step": index,
				"commands_restricted": model.NewBool(false, model.Loc{}), "token_to_agent": model.NewBool(j.token, model.Loc{}),
				"env_secrets": strList(slices.Compact(j.names)), "log_visibility": ghaString("not_assessed"),
			}})
		}
	}
	slices.SortFunc(out.Hits, CompareHits)
	slices.SortFunc(out.Unassessed, func(a, b Unassessed) int { return strings.Compare(a.Path, b.Path) })
	out.Unassessed = slices.Compact(out.Unassessed)
	return out, nil
}

func azureScriptStep(r model.Value) bool {
	switch stringAt(r, "kind") {
	case "script", "bash", "pwsh", "powershell":
		return true
	case "task":
		return slices.Contains([]string{"Bash", "CmdLine", "PowerShell", "AzureCLI"}, stringAt(r, "task"))
	default:
		return false
	}
}
