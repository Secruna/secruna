// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"regexp"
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
	// azureTokenRefs finds the job token in text, also through the variables a
	// job declares or inherits; their names are lower-case.
	azureTokenRefs struct {
		macro, index *regexp.Regexp
		vars         map[string]string
	}
)

// in reports whether s names the job token. seen holds the variables already
// followed, so that a cycle ends.
func (a azureTokenRefs) in(s string, seen map[string]bool) bool {
	if a.index.MatchString(s) {
		return true
	}
	for _, m := range a.macro.FindAllStringSubmatch(s, -1) {
		name := strings.ToLower(m[1])
		if azureAccessToken(name) {
			return true
		}
		if value, declared := a.vars[name]; declared && !seen[name] {
			seen[name] = true
			if a.in(value, seen) {
				return true
			}
		}
	}
	return false
}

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
	refs := azureTokenRefs{
		macro: regexp.MustCompile(azureMacroExpr),
		index: regexp.MustCompile(`(?i)\$(?:\[|\{\{).*\bvariables\[\s*'system\.accesstoken'\s*\]`),
	}
	jobVars := map[string]map[string]string{}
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
		if n.Kind == model.KindCIPipeline {
			complete, ok := ghaField(r, "model_complete").Bool()
			if !ok || !complete || ghaField(r, "external_references").Len() > 0 {
				unknown(n.File)
			}
		}
		if n.Kind == model.KindCIJob {
			vars := map[string]string{}
			for _, m := range ghaField(ghaField(r, "reachable_variables"), "env").Members() {
				// A literal secret has no text and is not a reference to the token.
				vars[strings.ToLower(m.Key)], _ = m.Value.Str()
			}
			jobVars[azureJobKey(n)] = vars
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
			refs.vars = jobVars[azureJobKey(n)]
			r := model.NewMap(n.Fields, model.Loc{})
			if azureScriptStep(r) {
				raw, ok := ghaField(r, "script").Str()
				_, file := r.Get("script_from_file")
				if !ok || file != model.StatusAbsent || len(raw) > MaxMatchInput || strings.Contains(raw, "${{") || strings.Contains(raw, "$[") {
					unknown(n.File)
				} else if facts, err := classify.Facts(raw); err != nil {
					unknown(n.File)
				} else {
					if effs, err := classify.Unwrap(raw); err != nil || azureHiddenProgram(effs, clis) {
						unknown(n.File)
					}
					for _, seg := range facts.Segments {
						if seg.Program == classify.ProgramDynamic || slices.ContainsFunc([]string{".sh", ".ps1", ".cmd", ".bat"}, func(ext string) bool { return strings.HasSuffix(seg.Program, ext) }) {
							unknown(n.File) // the called program may hide an agent invocation
						}
						agent = agent || agentOf(runnerCall(append([]string{seg.Program}, seg.Args...)), clis) != ""
					}
					if agent {
						j.agents = append(j.agents, i)
						j.token = j.token || refs.in(raw, map[string]bool{})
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
				token := agent && refs.in(value, map[string]bool{})
				j.token = j.token || token
				if token && m.Key == "SYSTEM_ACCESSTOKEN" {
					continue
				}
				if agent && slices.Contains(ciModelKeys, m.Key) {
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

// azureHiddenProgram reports whether a command runs code that is not read and
// may call an agent: a shell or an interpreter on a file or on its standard
// input, a sourced file, a shell body or eval words that are not literal, or a
// program named by a relative path that is no agent CLI.
func azureHiddenProgram(effs []classify.Effective, clis []agentCLI) bool {
	return slices.ContainsFunc(effs, func(e classify.Effective) bool {
		if slices.Contains([]classify.Form{classify.FormShellFile, classify.FormSource, classify.FormFile, classify.FormShellStdin, classify.FormStdin}, e.Form) {
			return true
		}
		if (e.Form == classify.FormShellCommand || e.Form == classify.FormEval) && len(e.Inner) == 0 {
			return true
		}
		local := strings.Contains(e.Word, "/") && !strings.HasPrefix(e.Word, "/")
		agent := slices.ContainsFunc(clis, func(c agentCLI) bool { return c.program == e.Program })
		return local && !agent || azureHiddenProgram(e.Inner, clis)
	})
}

// azureScriptStep reports a step whose script the model holds: a shell step
// or a task at the major version whose inputs the reference describes.
func azureScriptStep(r model.Value) bool {
	switch stringAt(r, "kind") {
	case "script", "bash", "pwsh", "powershell":
		return true
	case "task":
		return slices.Contains([]string{"Bash@3", "CmdLine@2", "PowerShell@2", "AzureCLI@2"}, stringAt(r, "task")+"@"+stringAt(r, "task_major"))
	default:
		return false
	}
}
