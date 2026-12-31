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

// AzureJobToken reports the three visible ways a job token reaches an agent.
// The platform reference remains UNVERIFIED; grants and scope are not assessed.
type AzureJobToken struct{ agentDetector }

// Name implements Detector.
func (AzureJobToken) Name() string { return "azure_job_token" }

// Kinds includes pipeline completeness and positioned job and step facts.
func (AzureJobToken) Kinds() []string {
	return []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep}
}

// AzureSecretExposure reports variable references and inherited group names.
// The platform reference remains UNVERIFIED; group contents are not assessed.
type AzureSecretExposure struct{ AzureJobToken }

// Name implements Detector.
func (AzureSecretExposure) Name() string { return "azure_secret_exposure" }

// Detect implements Detector.
func (AzureJobToken) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	return azureExposures(ctx, in, false)
}

// Detect implements Detector.
func (AzureSecretExposure) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	return azureExposures(ctx, in, true)
}

type azureScan struct {
	out    DetectOutput
	macros *regexp.Regexp
	pat    *regexp.Regexp
	clis   []agentCLI
}

func (d *azureScan) unknown(path string) {
	d.out.Unassessed = append(d.out.Unassessed, Unassessed{Path: path, Reason: "input_unparsed"})
}

// azureJobKey uses the parser's job ordinal, not a YAML name: stages and
// repeated local templates may contain identical job names and source paths.
func azureJobKey(n model.Node) string { return n.File + "\x00" + fieldValue(n, "job_index").String() }

func azureExposures(ctx context.Context, in DetectInput, secrets bool) (DetectOutput, error) {
	if err := ctx.Err(); err != nil {
		return DetectOutput{}, err
	}
	clis, err := fetchParamsOf(in.Params, in.Lists)
	if err != nil {
		return DetectOutput{}, err
	}
	d := azureScan{
		clis: clis, macros: regexp.MustCompile(`\$\(([A-Za-z_][A-Za-z0-9_.-]*)\)`),
		// PAT ends its word: acmePat and PATToken match, PATH and dispatchKey do not.
		pat: regexp.MustCompile(`PAT([^A-Za-z]|[A-Z][a-z]|$)|[Pp]at([^a-z]|$)`),
	}
	var nodes []model.Node
	if in.Nodes != nil {
		nodes = in.Nodes.Nodes()
	}
	steps := map[string][]int{}
	found := false
	for i, n := range nodes {
		if stringAt(n.Root(), "platform") != azurePlatform {
			continue
		}
		switch n.Kind {
		case model.KindCIPipeline:
			found = true
			if complete, ok := fieldValue(n, "model_complete").Bool(); !ok || !complete {
				d.unknown(n.File)
			}
		case model.KindCIStep:
			steps[azureJobKey(n)] = append(steps[azureJobKey(n)], i)
		}
	}
	if !found {
		d.unknown("")
	}
	for ji, job := range nodes {
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		if job.Kind != model.KindCIJob || stringAt(job.Root(), "platform") != azurePlatform {
			continue
		}
		key := azureJobKey(job)
		indexes := steps[key]
		delete(steps, key)
		slices.SortFunc(indexes, func(a, b int) int {
			x, _ := fieldValue(nodes[a], "index").Int()
			y, _ := fieldValue(nodes[b], "index").Int()
			return int(x - y)
		})
		persisted, agentJob := false, false
		for _, si := range indexes {
			if err := ctx.Err(); err != nil {
				return DetectOutput{}, err
			}
			st := nodes[si]
			if azureTokenStepKind(st) == "checkout" {
				on, known := fieldValue(st, "persist_credentials").Bool()
				checkout, named := fieldValue(st, "checkout").Str()
				if !known || !named || strings.Contains(checkout, "$") {
					d.unknown(st.File)
				}
				persisted = persisted || (known && on && named && checkout != "none" && checkout != "" && !strings.Contains(checkout, "$"))
				continue
			}
			raw := d.text(fieldValue(st, "script"), st.File)
			agents := d.agents(st, raw)
			if len(agents) == 0 {
				continue
			}
			agentJob = true
			modelKeys := slices.Clone(ciModelKeys)
			for _, program := range agents {
				modelKeys = append(modelKeys, ghaCLICredentialEnv(program)...)
			}
			env := fieldValue(st, "env")
			if env.Kind() != model.KindNull && env.Kind() != model.KindMap {
				d.unknown(st.File)
			}
			modelNames := []string{}
			for _, m := range env.Members() {
				if slices.Contains(modelKeys, strings.ToUpper(m.Key)) {
					modelNames = append(modelNames, d.names(d.text(m.Value, st.File), st.File)...)
				}
			}
			names := d.names(raw, st.File)
			via := []string{}
			if slices.ContainsFunc(names, azureAccessToken) {
				via = append(via, "macro")
			}
			envToken := false
			for _, m := range env.Members() {
				refs := d.names(d.text(m.Value, st.File), st.File)
				envToken = envToken || slices.ContainsFunc(refs, azureAccessToken)
				if !slices.Contains(modelKeys, strings.ToUpper(m.Key)) {
					names = append(names, refs...)
				}
			}
			if envToken {
				via = append(via, "env")
			}
			if persisted {
				via = append(via, "persist_credentials")
			}
			if !secrets {
				for _, v := range via {
					d.hit(si, st, job, map[string]model.Value{"step": fieldValue(st, "index"), "via": bbString(v), "token_grants": bbString(notAssessed), "job_authorisation_scope": bbString(notAssessed)})
				}
				continue
			}
			names = slices.DeleteFunc(names, func(n string) bool {
				return azurePredefined(strings.ToLower(n)) || slices.ContainsFunc(modelNames, func(k string) bool { return strings.EqualFold(n, k) })
			})
			slices.Sort(names)
			names = slices.Compact(names)
			if len(names) > 0 {
				d.secretHit(si, st, job, "step", names, nil)
			}
		}
		if secrets && agentJob {
			d.groups(ji, job)
		}
	}
	for _, indexes := range steps {
		for _, i := range indexes {
			d.unknown(nodes[i].File)
		}
	}
	slices.SortFunc(d.out.Hits, CompareHits)
	slices.SortFunc(d.out.Unassessed, func(a, b Unassessed) int { return strings.Compare(a.Path, b.Path) })
	d.out.Unassessed = slices.Compact(d.out.Unassessed)
	return d.out, nil
}

func (d *azureScan) text(v model.Value, file string) string {
	if v.Kind() == model.KindNull {
		return ""
	}
	s, ok := v.Str()
	_, redacted := v.Secret()
	if !ok || redacted || len(s) > MaxMatchInput {
		d.unknown(file)
		return ""
	}
	return s
}

// Azure macros expand even inside shell quotes. Only literal variable names
// are retained; runtime/template expressions and malformed macros are unknown.
func (d *azureScan) names(s, file string) []string {
	rest := d.macros.ReplaceAllString(s, "AZURE_VALUE")
	if strings.Contains(rest, "$(") || strings.Contains(rest, "${{") || strings.Contains(rest, "$[") {
		d.unknown(file)
	}
	var names []string
	for _, m := range d.macros.FindAllStringSubmatch(s, -1) {
		names = append(names, m[1])
	}
	return names
}

// agents returns the programs of the agent CLI calls of a step, none when the
// step runs no agent or cannot be read.
func (d *azureScan) agents(st model.Node, raw string) []string {
	kind := azureTokenStepKind(st)
	if kind == "task" {
		task := stringAt(st.Root(), "task") + "@" + stringAt(st.Root(), "task_major")
		if !slices.Contains([]string{"Bash@3", "CmdLine@2", "PowerShell@2", "AzureCLI@2"}, task) {
			d.unknown(st.File)
			return nil
		}
	} else if !slices.Contains([]string{"script", "bash", "pwsh", "powershell"}, kind) {
		if kind == "" {
			d.unknown(st.File)
		}
		return nil
	}
	if raw == "" {
		d.unknown(st.File)
		return nil
	}
	// A placeholder is for shell parsing only; the original supplies evidence.
	masked := d.macros.ReplaceAllString(raw, "AZURE_VALUE")
	if strings.Contains(masked, "${{") || strings.Contains(masked, "$[") {
		d.unknown(st.File)
		return nil
	}
	facts, err := classify.Facts(masked)
	if err != nil {
		d.unknown(st.File)
		return nil
	}
	var agents []string
	for _, seg := range facts.Segments {
		if strings.Contains(seg.Program, "AZURE_VALUE") || strings.Contains(seg.Program, "$") {
			d.unknown(st.File)
		}
		if program := agentOf(append([]string{seg.Program}, seg.Args...), d.clis); program != "" {
			agents = append(agents, program)
		}
	}
	return agents
}

// azureTokenStepKind reads the parser's step kind (script, task, checkout, …).
// Node.Root keeps "kind" for the node kind, so the step's own field is read
// from Fields; an absent or non-string field yields "" (not assessed).
func azureTokenStepKind(st model.Node) string {
	for _, m := range st.Fields {
		if m.Key == "kind" {
			s, _ := m.Value.Str()
			return s
		}
	}
	return ""
}

func azureAccessToken(name string) bool { return strings.EqualFold(name, "System.AccessToken") }

func (d *azureScan) hit(subject int, n, job model.Node, ev map[string]model.Value) {
	file := stringAt(n.Root(), "source_file")
	if file == "" {
		file = n.File
	}
	line, _ := ghaField(fieldValue(n, "position"), "line").Int()
	ev["file"], ev["job"] = bbString(file), fieldValue(job, "id")
	d.out.Hits = append(d.out.Hits, DetectHit{Subject: subject, Location: Location{Path: file, Line: int(line)}, Evidence: ev})
}

func (d *azureScan) secretHit(subject int, n, job model.Node, level string, names, groups []string) {
	d.hit(subject, n, job, map[string]model.Value{
		"level": bbString(level), "secret_names": strList(names), "variable_groups": strList(groups),
		"pat_suspected":  model.NewBool(slices.ContainsFunc(names, d.patSuspected), model.Loc{}),
		"group_contents": bbString(notAssessed),
	})
}

// patSuspected is the access-token name heuristic of the CI platforms. Azure
// variable names also use dots, dashes and camel case between their words.
func (d *azureScan) patSuspected(name string) bool {
	return ciPATSuspected(name, "GITHUB_TOKEN", "GH_TOKEN", "PERSONAL", "BOT_TOKEN") || d.pat.MatchString(name)
}

func (d *azureScan) groups(subject int, job model.Node) {
	groups := fieldValue(job, "variable_groups")
	if groups.Kind() != model.KindList {
		d.unknown(job.File)
		return
	}
	for _, level := range []string{"pipeline", "stage", "job"} {
		var names []string
		for _, g := range groups.Items() {
			name := d.text(ghaField(g, "name"), job.File)
			scope := stringAt(g, "level")
			if !slices.Contains([]string{"pipeline", "stage", "job"}, scope) {
				d.unknown(job.File)
			}
			if name != "" && scope == level {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		names = slices.Compact(names)
		if len(names) > 0 {
			d.secretHit(subject, job, job, level, nil, names)
		}
	}
}
