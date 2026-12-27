// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// Azure platform, ref sources, fixed unassessed details, trigger names and expression patterns.
// Expressions use $(name) or ${{ parameters.name[.path] }} and are compiled per call.
const (
	azurePlatform                                       = "azure-pipelines"
	azSourcePullRef, azSourceWebhook, azSourceParameter = "pull_ref", "webhook", "parameter"
	azSourceQueue, azSourceContributor                  = "queue_variable", "contributor_variable"

	detailAzureStep      = "a step of the agent job cannot be read"
	detailAzureTask      = "a task after an untrusted fetch may run an agent"
	detailAzureTaskAgent = "a task without an inline script may run an agent"
	detailAzureTemplate  = "a git command with a template parameter cannot be judged"
	detailAzureTriggers  = "the runs that reach the job cannot be judged"

	azTriggerPR, azTriggerManual, azTriggerResource = "PullRequest", "Manual", "ResourceTrigger"

	azureMacroExpr = `\$\(([A-Za-z0-9_.-]+)\)`
	azureParamExpr = `\$\{\{\s*parameters\.([A-Za-z0-9_-]+)((?:\.[A-Za-z0-9_-]+)*)\s*\}\}`
)

// azureContributorVars are the lower-case predefined variables an outside contributor controls.
func azureContributorVars() []string {
	return []string{
		"system.pullrequest.sourcebranch", "system.pullrequest.sourcerepositoryuri", "build.sourceversionmessage",
		"build.sourceversionauthor", "build.requestedfor", "build.requestedforemail", "build.queuedby",
	}
}

// azurePredefined reports whether a lower-case variable is predefined, so not settable at queue time
// and no additional secret. It knows name families, not names: the platform reference lists none.
func azurePredefined(lower string) bool {
	return lower == "tf_build" || slices.ContainsFunc(
		[]string{"system.", "build.", "agent.", "pipeline.", "common.", "environment.", "resources.", "release.", "strategy.", "checks."},
		func(p string) bool { return strings.HasPrefix(lower, p) })
}

// azureJob is an Azure ci_job node with its pipeline and its step positions in model order.
type azureJob struct {
	file       string
	root, pipe model.Value
	steps      []int
}

// azureJobs returns the jobs in model order; a step whose index does not grow starts the next job of its id.
func azureJobs(nodes []model.Node) []azureJob {
	var jobs []azureJob
	byKey, pipes := map[string][]int{}, map[string]model.Value{}
	for _, n := range nodes {
		switch root := n.Root(); {
		case stringAt(root, "platform") != azurePlatform:
		case n.Kind == model.KindCIPipeline:
			pipes[n.File] = root
		case n.Kind == model.KindCIJob:
			k := n.File + "\x00" + stringAt(root, "id")
			byKey[k] = append(byKey[k], len(jobs))
			jobs = append(jobs, azureJob{file: n.File, root: root})
		}
	}
	occurrence, last := map[string]int{}, map[string]int64{}
	for i, n := range nodes {
		root := n.Root()
		if n.Kind != model.KindCIStep || stringAt(root, "platform") != azurePlatform {
			continue
		}
		k := n.File + "\x00" + stringAt(root, "job")
		index, _ := ghaField(root, "index").Int()
		pos, seen := occurrence[k]
		if seen && index <= last[k] {
			pos++
		}
		occurrence[k], last[k] = pos, index
		if list := byKey[k]; pos < len(list) {
			jobs[list[pos]].steps = append(jobs[list[pos]].steps, i)
		}
	}
	for k := range jobs {
		jobs[k].pipe = pipes[jobs[k].file]
	}
	return jobs
}

// azureTriggerNames returns the names of a triggers list.
func azureTriggerNames(triggers model.Value) []string {
	var out []string
	for _, t := range triggers.Items() {
		out = append(out, stringAt(t, "name"))
	}
	return out
}

// azureStepKind is a step's kind field (script, task, checkout, …), which Root shadows.
func azureStepKind(n model.Node) model.Value {
	v := model.NewNull(model.Loc{})
	for _, m := range n.Fields {
		if m.Key == "kind" {
			v = m.Value
		}
	}
	return v
}

// azureScript is a step's script text; reason says why a script cannot be judged.
func azureScript(root model.Value) (text string, ok bool, reason string) {
	script := ghaField(root, "script")
	text, ok = script.Str()
	switch _, redacted := script.Secret(); {
	case redacted:
		return "", false, reasonUnsupported
	case !ok && script.Kind() != model.KindNull:
		return "", false, unjudged(script)
	}
	return text, ok, ""
}

// azureStepLocation is the file a step was read from (template or pipeline) and its line.
func azureStepLocation(n model.Node) Location {
	l := lineLocation(n)
	if f := stringAt(n.Root(), "source_file"); f != "" {
		l.Path = f
	}
	return l
}

// azureDeclared returns the lower-case variable names the YAML declares for a job.
func azureDeclared(job model.Value) []string {
	vars, _ := ghaField(job, "reachable_variables").Get("vars")
	var out []string
	for _, v := range vars.Items() {
		s, _ := v.Str()
		out = append(out, strings.ToLower(s))
	}
	return out
}

// azureMacroSource is the ref source of a macro's variable: contributor, queue-time, or "".
func azureMacroSource(name string, declared []string) string {
	switch lower := strings.ToLower(name); {
	case slices.Contains(azureContributorVars(), lower):
		return azSourceContributor
	case azurePredefined(lower), slices.Contains(declared, lower):
		return ""
	}
	return azSourceQueue
}

// azureAgent returns the agent CLI that a script calls, or "".
func azureAgent(text string, clis []agentCLI) string {
	for _, c := range shellCommands(text) {
		words := shellWords(c.text)
		for len(words) > 0 && isAssign(words[0]) {
			words = words[1:]
		}
		if len(words) == 0 {
			continue
		}
		if a := agentOf(words, clis); a != "" {
			return a
		}
	}
	return ""
}

// azureWords joins the words of an unquoted ${{ … }} expression into one word.
func azureWords(words []string) []string {
	var out []string
	for k := 0; k < len(words); k++ {
		w := words[k]
		if i := strings.LastIndex(w, "${{"); i >= 0 && !strings.Contains(w[i:], "}}") {
			for k+1 < len(words) && !strings.Contains(w[i:], "}}") {
				k++
				w += " " + words[k]
			}
		}
		out = append(out, w)
	}
	return out
}

// sortedOutput sorts hits and unassessed records as Detect must return them.
func sortedOutput(out DetectOutput) DetectOutput {
	slices.SortStableFunc(out.Hits, CompareHits)
	slices.SortFunc(out.Unassessed, func(a, b Unassessed) int {
		return strings.Compare(a.Path+"\x00"+a.Reason+"\x00"+a.Detail, b.Path+"\x00"+b.Reason+"\x00"+b.Detail)
	})
	out.Unassessed = slices.Compact(out.Unassessed)
	return out
}

// azureDetector holds the methods both Azure detectors share.
type azureDetector struct{}

// Version is the detector version.
func (azureDetector) Version() int { return 1 }

// Kinds lists the node kinds the detector reads.
func (azureDetector) Kinds() []string {
	return []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep}
}

// CheckParams validates agent_clis, a data list of "<program> <marker>"; unknown keys are errors.
func (azureDetector) CheckParams(params map[string]any, lists DataLists) error {
	_, err := fetchParamsOf(params, lists)
	return err
}

// AzureAgentExposure is azure_agent_exposure (SCN-631): every agent step of
// an Azure job, which the file cannot keep from pull-request runs.
type AzureAgentExposure struct{ azureDetector }

// Name is the detector name used in rule files.
func (AzureAgentExposure) Name() string { return "azure_agent_exposure" }

// Detect runs on one unit: one hit per agent step.
func (AzureAgentExposure) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	clis, err := fetchParamsOf(in.Params, in.Lists)
	if err != nil {
		return DetectOutput{}, err
	}
	macro, nodes := regexp.MustCompile(azureMacroExpr), in.Nodes.Nodes()
	var out DetectOutput
	for _, j := range azureJobs(nodes) {
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		declared := azureDeclared(j.root)
		groups, _ := ghaField(j.root, "reachable_variables").Get("groups")
		checkout := false
		for _, i := range j.steps {
			root, kind := nodes[i].Root(), azureStepKind(nodes[i])
			text, ok, reason := azureScript(root)
			if reason == "" && kind.IsUnknown() {
				reason = unjudged(kind)
			}
			if reason != "" { // a step that cannot be read may be the agent call
				out.Unassessed = append(out.Unassessed, Unassessed{Path: j.file, Reason: reason, Detail: detailAzureStep})
				continue
			}
			if !ok {
				s, _ := kind.Str()
				checkout = checkout || s == "checkout"
				if s == "task" { // a task without an inline script may still run an agent
					out.Unassessed = append(out.Unassessed, Unassessed{Path: j.file, Reason: reasonUnsupported, Detail: detailAzureTaskAgent})
				}
				continue
			}
			agent := azureAgent(text, clis)
			if agent == "" {
				continue
			}
			ev := map[string]model.Value{
				"file": ghaString(j.file), "job": ghaString(stringAt(j.root, "id")), "agent": ghaString(agent),
				"pr_trigger": azurePRTrigger(j.pipe), "webhooks": azureWebhooks(j.pipe),
				"variable_groups": groups, "env_secrets": azureEnvSecrets(root, declared, macro),
				"token_to_agent": azureToken(root, text, checkout),
			}
			for _, k := range []string{"repository_host", "fork_settings", "branch_policy", "webhook_sender"} {
				ev[k] = ghaString(notAssessed)
			}
			out.Hits = append(out.Hits, DetectHit{Subject: i, Location: azureStepLocation(nodes[i]), Evidence: ev})
		}
	}
	return sortedOutput(out), nil
}

// azurePRTrigger is the pr: key: absent, none, or not_assessed (branch filters are not recorded).
func azurePRTrigger(pipe model.Value) model.Value {
	for _, t := range ghaField(pipe, "triggers").Items() {
		switch {
		case stringAt(t, "name") != azTriggerPR:
			continue
		case t.Loc().Line == 0:
			return ghaString("absent")
		case ghaField(t, "trust").IsUnknown():
			return ghaString("none")
		}
		return ghaString(notAssessed)
	}
	return ghaString(notAssessed)
}

// azureWebhooks is [] without a resource trigger, the webhook names of the
// resource trigger, or not_assessed when it names none (another resource fired it).
func azureWebhooks(pipe model.Value) model.Value {
	for _, t := range ghaField(pipe, "triggers").Items() {
		if stringAt(t, "name") != azTriggerResource {
			continue
		}
		if hooks := ghaField(t, "webhooks"); len(hooks.Items()) > 0 {
			return hooks
		}
		return ghaString(notAssessed)
	}
	return strList(nil)
}

// azureEnvSecrets returns the env names of a step that map an undeclared,
// non-predefined variable or a literal secret, without the model credential;
// an unreadable env is not_assessed.
func azureEnvSecrets(step model.Value, declared []string, macro *regexp.Regexp) model.Value {
	env, names := ghaField(step, "env"), []model.Value{}
	if env.Kind() == model.KindNull {
		return model.NewList(names, model.Loc{})
	}
	if env.Kind() != model.KindMap {
		return ghaString(notAssessed)
	}
	for _, m := range env.Members() {
		if slices.Contains(ciModelKeys, m.Key) {
			continue
		}
		s, isStr := m.Value.Str()
		_, secret := m.Value.Secret()
		if secret || !isStr || slices.ContainsFunc(macro.FindAllStringSubmatch(s, -1), func(x []string) bool {
			lower := strings.ToLower(x[1])
			return !slices.Contains(declared, lower) && !azurePredefined(lower)
		}) {
			names = append(names, ghaString(m.Key))
		}
	}
	return model.NewList(names, model.Loc{})
}

// azureToken is true when $(System.AccessToken) is in the step; a checkout
// before it (persistCredentials is not recorded) leaves it not_assessed.
func azureToken(step model.Value, text string, checkout bool) model.Value {
	has := func(s string) bool { return strings.Contains(strings.ToLower(s), "$(system.accesstoken)") }
	found := has(text)
	for _, m := range ghaField(step, "env").Members() {
		s, _ := m.Value.Str()
		found = found || has(s)
	}
	switch {
	case found:
		return model.NewBool(true, model.Loc{})
	case checkout:
		return ghaString(notAssessed)
	}
	return model.NewBool(false, model.Loc{})
}

// AzureUntrustedFetch is azure_untrusted_fetch (SCN-632): in a job that a
// non-pull-request trigger reaches, a git command of an untrusted ref into
// the directory in which a later agent CLI of the same job starts.
type AzureUntrustedFetch struct{ azureDetector }

// Name is the detector name used in rule files.
func (AzureUntrustedFetch) Name() string { return "azure_untrusted_fetch" }

// Detect walks the steps of each Azure job in model order.
func (AzureUntrustedFetch) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	clis, err := fetchParamsOf(in.Params, in.Lists)
	if err != nil {
		return DetectOutput{}, err
	}
	nodes := in.Nodes.Nodes()
	var out DetectOutput
	for _, j := range azureJobs(nodes) {
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		j.fetch(nodes, azureWalkNodes(nodes), clis, &out)
	}
	return sortedOutput(out), nil
}

// fetch walks one job; each step starts in the working directory with its own env.
func (a azureJob) fetch(nodes, walked []model.Node, clis []agentCLI, out *DetectOutput) {
	resource := slices.Contains(azureTriggerNames(ghaField(a.pipe, "triggers")), azTriggerResource)
	j := &fetchJob{job: a.root, base: map[string]string{}, spec: a.spec(azureDeclared(a.root), resource)}
	var hits []DetectHit
	for _, i := range a.steps {
		root := nodes[i].Root()
		kind, _ := azureStepKind(nodes[i]).Str()
		if _, ok, reason := azureScript(root); reason != "" && len(j.fetches) > 0 {
			j.unassessed(reason, detailAzureStep) // it may run an agent after the fetch
		} else if reason != "" {
			j.later(reason, detailFetchLine) // a redacted script may hold the fetch
		} else if !ok && kind == "task" && len(j.fetches) > 0 {
			j.unassessed(reasonUnsupported, detailAzureTask)
		}
		j.cwd, j.vars = ".", maps.Clone(j.base)
		for _, m := range ghaField(root, "env").Members() {
			s, _ := m.Value.Str()
			if _, src := j.taint(s); src != "" {
				j.vars[m.Key] = src
			}
		}
		hits = append(hits, j.walk(walked, []int{i}, clis)...)
	}
	triggers := ghaField(a.root, "triggers")
	if triggers.IsUnknown() {
		if len(hits) > 0 || j.reason != "" {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: a.file, Reason: unjudged(triggers), Detail: detailAzureTriggers})
		}
		return
	}
	names := azureTriggerNames(triggers)
	checked := slices.ContainsFunc(names, func(n string) bool { return n != azTriggerPR })
	// A member queuing the run sets parameters and queue-time variables, unless a Build.Reason condition (not judged) intervenes.
	narrowed := strings.Contains(strings.ToLower(stringAt(a.root, "condition")), "build.reason")
	// A parameter or queue-time variable fetch is reachable by a queued run, so
	// what cannot be judged after it is reported even without a checked trigger.
	relevant := checked || slices.ContainsFunc(j.fetches, func(f untrustedFetch) bool {
		return f.source == azSourceParameter || f.source == azSourceQueue
	})
	for _, h := range hits {
		src, _ := h.Evidence["ref_source"].Str()
		if (src == azSourceParameter || src == azSourceWebhook) && len(h.Related) > 0 && h.Related[0].Path != a.file {
			j.unassessed(reasonUnsupported, detailAzureTemplate) // its value is set where the template is used
			continue
		}
		list := slices.Clone(names)
		if (src == azSourceParameter || src == azSourceQueue) && !narrowed && !slices.Contains(list, azTriggerManual) {
			list = append(list, azTriggerManual)
		}
		if !checked && len(list) == len(names) {
			if narrowed && (src == azSourceParameter || src == azSourceQueue) {
				// The condition is not judged: it may still let a queued run through.
				out.Unassessed = append(out.Unassessed, Unassessed{Path: a.file, Reason: reasonUnsupported, Detail: detailAzureTriggers})
			}
			continue
		}
		relevant = true
		h.Evidence["triggers"] = strList(list)
		out.Hits = append(out.Hits, h)
	}
	if j.reason != "" && relevant {
		out.Unassessed = append(out.Unassessed, Unassessed{Path: a.file, Reason: j.reason, Detail: j.detail})
	}
}

// azureWalkNodes gives the shared walker each step's script as "run" and the file it was read from.
func azureWalkNodes(nodes []model.Node) []model.Node {
	out := slices.Clone(nodes)
	for i := range out {
		out[i].File, out[i].Fields = azureStepLocation(nodes[i]).Path, slices.Clone(out[i].Fields)
		for k := range out[i].Fields {
			if out[i].Fields[k].Key == "script" {
				out[i].Fields[k].Key = "run"
			}
		}
	}
	return out
}

// spec reads refs/pull/, contributor variables (macro or env), parameters and queue-time variables.
func (a azureJob) spec(declared []string, resource bool) fetchSpec {
	macro, param := regexp.MustCompile(azureMacroExpr), regexp.MustCompile(azureParamExpr)
	var envNames []string
	for _, v := range azureContributorVars() {
		envNames = append(envNames, strings.ToUpper(strings.ReplaceAll(v, ".", "_")))
	}
	return fetchSpec{
		named: func(name string) string {
			if slices.Contains(envNames, name) {
				return azSourceContributor
			}
			return ""
		},
		literal: func(text string) (int, int, string) {
			start, end := markedWord(text, "refs/pull/")
			source := ""
			if start >= 0 {
				source = azSourcePullRef
			}
			take := func(s, e int, src string) {
				if src != "" && (start < 0 || s < start) {
					start, end, source = s, e, src
				}
			}
			for _, m := range macro.FindAllStringSubmatchIndex(text, -1) {
				if src := azureMacroSource(text[m[2]:m[3]], declared); src != "" {
					take(m[0], m[1], src)
					break
				}
			}
			if m := param.FindStringSubmatchIndex(text); m != nil {
				src := azSourceParameter
				if m[5] > m[4] && resource {
					src = azSourceWebhook // parameters.<webhook>.<path> of a resource-triggered pipeline
				}
				take(m[0], m[1], src)
			}
			return start, end, source
		},
		words: azureWords,
		shell: func(string) string { return "" },
		hit: func(_ *fetchJob, _ model.Node, i int, line Location, agent string, f untrustedFetch) DetectHit {
			return DetectHit{Subject: i, Location: line, Related: []Location{f.loc}, Evidence: map[string]model.Value{
				"file": ghaString(a.file), "job": ghaString(stringAt(a.root, "id")),
				"fetch_command": ghaString(f.cmd), "ref_expression": ghaString(f.ref), "ref_source": ghaString(f.source),
				"checkout_dir": model.NewNull(model.Loc{}), // the agent's directory, which every hit fetched into
				"agent":        ghaString(agent), "webhook_sender": ghaString(notAssessed),
			}}
		},
	}
}
