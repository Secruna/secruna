// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/classify"
)

// gitlabPlatform is the platform of the nodes of the GitLab CI parser.
const gitlabPlatform = "gitlab-ci"

// The details of the GitLab detectors' unassessed records (fixed text,
// SEC-4).
const (
	detailGitLabSources    = "the pipeline sources of an agent job are not derived from the file"
	detailGitLabLine       = "a script line of the job cannot be read"
	detailGitLabScriptFile = "a script file that the job runs is not read"
	detailGitLabInclude    = "an include of the pipeline is not resolved"
	detailGitLabVars       = "a variable of the agent job cannot be read"
	detailGitLabScript     = "a script or program that the job calls is not read"
)

// The sources of untrusted values in GitLab jobs: a merge request ref named
// in a git command, and the variables a contributor or a relay controls.
const (
	gitlabMRRef       = "refs/merge-requests/"
	refSourceMRRef    = "merge_request_ref"
	refSourceMRVar    = "merge_request_variable"
	refSourceRelayVar = "relay_variable"
)

// gitlabMRVariables name the source branch, commit, ref or project of a
// merge request or an external pull request. CI_MERGE_REQUEST_REF_PATH
// holds refs/merge-requests/<iid>/head; CI_MERGE_REQUEST_SOURCE_PROJECT_URL
// is the fork itself.
var gitlabMRVariables = []string{ //nolint:gochecknoglobals // immutable table
	"CI_MERGE_REQUEST_SOURCE_BRANCH_NAME", "CI_MERGE_REQUEST_SOURCE_BRANCH_SHA",
	"CI_MERGE_REQUEST_REF_PATH", "CI_MERGE_REQUEST_SOURCE_PROJECT_URL",
	"CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_NAME", "CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_SHA",
}

// gitlabModelKeys are variables that hold the model credential; a job
// variable that references one is not an additional secret.
var gitlabModelKeys = []string{ //nolint:gochecknoglobals // immutable table
	"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "CODEX_API_KEY", "GEMINI_API_KEY", "CURSOR_API_KEY",
}

// gitlabRelayed reports whether a variable carries relayed text: the
// webhook body of a trigger pipeline or a variable of the vendor's mention
// relay (AI_FLOW_INPUT, AI_FLOW_CONTEXT, AI_FLOW_EVENT and the rest of the
// prefix).
func gitlabRelayed(name string) bool {
	return name == "TRIGGER_PAYLOAD" || strings.HasPrefix(name, "AI_FLOW_")
}

// gitlabPredefined reports whether GitLab or the runner sets a variable.
func gitlabPredefined(name string) bool {
	return name == "TRIGGER_PAYLOAD" || strings.HasPrefix(name, "CI_") ||
		strings.HasPrefix(name, "GITLAB_") || strings.HasPrefix(name, "RUNNER_")
}

// gitlabJob is a ci_job node of the GitLab parser with its step nodes.
type gitlabJob struct {
	file       string
	root       model.Value
	pipeline   model.Value // root of the ci_pipeline node before the job
	pipelineAt int         // position of that node in the node list
	at         int         // position of the job in the node list
	steps      []int       // positions in the node list, in model order
}

// gitlabJobs returns the GitLab jobs in model order and the files of
// pipelines whose model is not complete (an include not resolved). The
// parser emits each job before its steps; only the order within each node
// kind is relied on, so the steps of a job are those that follow the steps
// of the jobs before it, whatever the interleaving of kinds. The index of a
// step restarts at 0 in each job. A new group prefers the job in its own
// file, skipping same-named jobs without steps in earlier files. Inherited
// steps may name a template file instead; those retain job order.
func gitlabJobs(nodes []model.Node) ([]gitlabJob, []string) {
	var (
		jobs       []gitlabJob
		incomplete []string
		steps      []int
		pipeline   model.Value
		pipelineAt int
	)
	for i, n := range nodes {
		root := n.Root()
		if stringAt(root, "platform") != gitlabPlatform {
			continue
		}
		switch n.Kind {
		case model.KindCIPipeline:
			pipeline, pipelineAt = root, i
			if done, ok := ghaField(root, "model_complete").Bool(); !ok || !done {
				incomplete = append(incomplete, n.File)
			}
		case model.KindCIJob:
			jobs = append(jobs, gitlabJob{file: n.File, root: root, pipeline: pipeline, pipelineAt: pipelineAt, at: i})
		case model.KindCIStep:
			steps = append(steps, i)
		}
	}
	k := -1 // the job of the current step group
	for _, i := range steps {
		root := nodes[i].Root()
		id := stringAt(root, "job")
		if k >= 0 && stringAt(jobs[k].root, "id") == id {
			if index, ok := ghaField(root, "index").Int(); !ok || index != 0 {
				jobs[k].steps = append(jobs[k].steps, i)
				continue
			}
		}
		// Prefer the same file; an inherited script can name another file.
		next := -1
		for j := k + 1; j < len(jobs); j++ {
			if stringAt(jobs[j].root, "id") == id {
				if next < 0 {
					next = j
				}
				if jobs[j].file == nodes[i].File {
					next = j
					break
				}
			}
		}
		if next >= 0 {
			k = next
			jobs[k].steps = append(jobs[k].steps, i)
		}
	}
	return jobs, incomplete
}

// unreadVar returns the first of the job's variables that the model does
// not hold (the whole map when it is not one), and whether there is one.
func (g gitlabJob) unreadVar() (model.Value, bool) {
	vars, _ := ghaField(g.root, "reachable_variables").Get("env")
	if vars.Kind() != model.KindMap {
		return vars, true
	}
	for _, m := range vars.Members() {
		if k := m.Value.Kind(); k != model.KindString && k != model.KindNull {
			return m.Value, true
		}
	}
	return model.Value{}, false
}

// env returns the job's variables: name and value text, in model order.
func (g gitlabJob) env() [][2]string {
	vars, _ := ghaField(g.root, "reachable_variables").Get("env")
	var out [][2]string
	for _, m := range vars.Members() {
		s, _ := m.Value.Str()
		out = append(out, [2]string{m.Key, s})
	}
	return out
}

// refs returns the sorted names of the variables that texts reference and
// keep accepts.
func refs(texts []string, keep func(string) bool) []string {
	var out []string
	for _, t := range texts {
		for _, m := range shell().varRef.FindAllStringSubmatch(t, -1) {
			if name := cmp.Or(m[1], m[2]); keep(name) {
				out = append(out, name)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// relay returns the relay variables that the job's lines and variables
// reference.
func (g gitlabJob) relay(nodes []model.Node) []string {
	var texts []string
	for _, i := range g.steps {
		s, _ := ghaField(nodes[i].Root(), "run").Str()
		texts = append(texts, s)
	}
	for _, kv := range g.env() {
		texts = append(texts, kv[1])
	}
	return refs(texts, gitlabRelayed)
}

// sources is the evidence sources: the pipeline sources the model derives
// (merge_request_event), or not_assessed when it derives none.
func (g gitlabJob) sources() model.Value {
	t := ghaField(g.root, "triggers")
	if t.IsUnknown() {
		return ghaString(notAssessed)
	}
	var names []string
	for _, x := range t.Items() {
		names = append(names, ghaText(ghaField(x, "name")))
	}
	return strList(names)
}

// strList is a list of strings without positions.
func strList(ss []string) model.Value {
	out := make([]model.Value, 0, len(ss))
	for _, s := range ss {
		out = append(out, ghaString(s))
	}
	return model.NewList(out, model.Loc{})
}

// agentCall returns the program of the first agent call of the job's lines,
// and whether a line before it could not be read.
func (g gitlabJob) agentCall(nodes []model.Node, clis []agentCLI) (string, bool) {
	return g.firstCall(nodes, func(words []string) string { return agentOf(words, clis) })
}

// firstCall is agentCall with agent naming the agent CLI of a command, or "".
func (g gitlabJob) firstCall(nodes []model.Node, agent func(words []string) string) (string, bool) {
	unread := false
	for _, i := range g.steps {
		run := ghaField(nodes[i].Root(), "run")
		text, ok := run.Str()
		if !ok {
			unread = unread || run.Kind() != model.KindNull
			continue
		}
		for _, seg := range shellSegments(text) {
			words := shellWords(seg)
			for len(words) > 0 && shell().assign.MatchString(words[0]) {
				words = words[1:]
			}
			if len(words) > 0 {
				if name := agent(words); name != "" {
					return name, unread
				}
			}
		}
	}
	return "", unread
}

// exposedCall returns the first agent call of the job's lines (position and
// program), nested shells, eval, wrappers and compound commands included.
// Without one, detail says why the job may still call an agent; it is empty
// when every command was read.
func (g gitlabJob) exposedCall(nodes []model.Node, clis []agentCLI) (at int, agent, detail string) {
	for _, i := range g.steps {
		run := ghaField(nodes[i].Root(), "run")
		text, ok := run.Str()
		if !ok {
			if run.Kind() != model.KindNull {
				detail = cmp.Or(detail, detailGitLabLine)
			}
			continue
		}
		found, hidden := lineAgent(text, clis)
		if found != "" {
			return i, found, ""
		}
		detail = cmp.Or(detail, hidden)
	}
	if g.incomplete() {
		detail = cmp.Or(detail, detailGitLabExtends)
	}
	return -1, "", detail
}

// lineAgent returns the agent CLI that a script line starts, or why the
// line may start one that is not in its text.
func lineAgent(text string, clis []agentCLI) (agent, detail string) {
	facts, err := classify.Facts(text)
	if err != nil {
		detail = detailGitLabLine
	}
	for i, seg := range facts.Segments {
		if a := agentOf(append([]string{seg.Program}, seg.Args...), clis); a != "" {
			return a, ""
		}
		// The commands of a shell body that was read follow their segment, one
		// level deeper. A body with an expansion has none; its text alone
		// (InlineCode) does not show that it was read.
		bodyRead := i+1 < len(facts.Segments) && facts.Segments[i+1].Depth > seg.Depth
		if callsScript(seg, bodyRead) {
			detail = detailGitLabScript
		}
	}
	// The plain split also reads a line that does not parse and the
	// here-document that a shell runs.
	if a := azureAgent(text, clis); a != "" {
		return a, ""
	}
	return "", detail
}

// callsScript reports whether a command runs code that is not in the line:
// a program named by an expansion, a .sh file, or a shell or source with a
// .sh file or an expansion as an argument, unless the commands of its body
// were read (bodyRead). A script without that extension is not recognised.
func callsScript(seg classify.SegmentFacts, bodyRead bool) bool {
	if seg.Program == classify.ProgramDynamic || strings.HasSuffix(seg.Program, ".sh") {
		return true
	}
	if bodyRead || (seg.Program != "." && seg.Program != "source" && !isShell(seg.Program)) {
		return false
	}
	return slices.ContainsFunc(seg.Args, func(a string) bool {
		return strings.HasSuffix(a, ".sh") || strings.Contains(a, "$")
	})
}

// gitlabDetector holds what the GitLab detectors share: version, node
// kinds, params and the walk over the jobs.
type gitlabDetector struct{}

// Version is the detector version.
func (gitlabDetector) Version() int { return 1 }

// Kinds lists the node kinds the detector reads: the ci_pipeline, ci_job
// and ci_step nodes of the GitLab parser.
func (gitlabDetector) Kinds() []string {
	return []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep}
}

// CheckParams validates the params: agent_clis, the name of a data list of
// "<program> <marker>" entries. Unknown keys are errors.
func (gitlabDetector) CheckParams(params map[string]any, lists DataLists) error {
	_, err := fetchParamsOf(params, lists)
	return err
}

// detect runs job on each GitLab job in model order, with an unassessed
// record for each pipeline whose includes are not resolved.
func (gitlabDetector) detect(ctx context.Context, in DetectInput, job func(gitlabJob, []model.Node, []agentCLI, *DetectOutput)) (DetectOutput, error) {
	clis, err := fetchParamsOf(in.Params, in.Lists)
	if err != nil {
		return DetectOutput{}, err
	}
	nodes := in.Nodes.Nodes()
	jobs, incomplete := gitlabJobs(nodes)
	var out DetectOutput
	for _, f := range incomplete {
		out.Unassessed = append(out.Unassessed, Unassessed{Path: f, Reason: reasonUnsupported, Detail: detailGitLabInclude})
	}
	for _, g := range jobs {
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		job(g, nodes, clis, &out)
	}
	slices.SortStableFunc(out.Hits, CompareHits)
	slices.SortFunc(out.Unassessed, func(a, b Unassessed) int {
		return strings.Compare(a.Path+"\x00"+a.Reason+"\x00"+a.Detail, b.Path+"\x00"+b.Reason+"\x00"+b.Detail)
	})
	out.Unassessed = slices.Compact(out.Unassessed)
	return out, nil
}

// GitLabAgentExposure is the detector gitlab_agent_exposure of SCN-621: a
// GitLab CI job that calls an agent CLI and that merge request pipelines
// reach or that reads relayed text. An agent job whose pipeline sources the
// model does not derive, and a job that may call an agent from a script or
// template that is not read, are not assessed.
type GitLabAgentExposure struct{ gitlabDetector }

// Name is the detector name used in rule files.
func (GitLabAgentExposure) Name() string { return "gitlab_agent_exposure" }

// Detect reports each exposed agent job at its first agent call.
func (d GitLabAgentExposure) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	return d.detect(ctx, in, func(g gitlabJob, nodes []model.Node, clis []agentCLI, out *DetectOutput) {
		i, agent, detail := g.exposedCall(nodes, clis)
		if agent == "" {
			if detail != "" {
				out.Unassessed = append(out.Unassessed, Unassessed{Path: g.file, Reason: reasonUnsupported, Detail: detail})
			}
			return
		}
		relay, sources := g.relay(nodes), g.sources()
		if sources.Kind() != model.KindList && len(relay) == 0 {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: g.file, Reason: reasonUnsupported, Detail: detailGitLabSources})
			return
		}
		out.Hits = append(out.Hits, g.exposureHit(nodes, i, agent, relay, sources))
	})
}

// exposureHit is the hit of the agent call at node i of the job.
func (g gitlabJob) exposureHit(nodes []model.Node, i int, agent string, relay []string, sources model.Value) DetectHit {
	// The parser lists the names under secrets: and id_tokens: together
	// after "*" (the settings variables); the two are told apart only when
	// there is none.
	var secrets []string
	for _, v := range ghaField(g.root, "reachable_secrets").Items() {
		if s := ghaText(v); s != "*" {
			secrets = append(secrets, s)
		}
	}
	idTokens := strList(nil)
	if len(secrets) > 0 {
		idTokens = ghaString(notAssessed)
	}
	var values []string
	for _, kv := range g.env() {
		values = append(values, kv[1])
	}
	fork, _ := ghaField(g.root, "fork_condition").Bool()
	return DetectHit{
		Subject:  i,
		Location: lineLocation(nodes[i]),
		Evidence: map[string]model.Value{
			"file":            ghaString(g.file),
			"job":             ghaString(stringAt(g.root, "id")),
			"sources":         sources,
			"agent":           ghaString(agent),
			"relayed":         model.NewBool(len(relay) > 0, model.Loc{}),
			"relay_variables": strList(relay),
			"fork_gate":       model.NewBool(fork, model.Loc{}),
			"id_tokens":       idTokens,
			"secrets":         strList(secrets),
			"variables_referenced": strList(refs(values, func(name string) bool {
				return !gitlabPredefined(name) && !slices.Contains(gitlabModelKeys, name)
			})),
			"settings_variables":       ghaString(notAssessed),
			"fork_pipelines_in_parent": ghaString(notAssessed),
			"relay_gate":               ghaString(notAssessed),
		},
	}
}

// GitLabUntrustedFetch is the detector gitlab_untrusted_fetch of SCN-622:
// in one GitLab CI job, a git fetch, checkout, switch, reset, pull or clone
// of a merge request ref, of a merge request source branch variable or of a
// value read from relayed text, into the directory in which an agent CLI of
// the same job is started later. before_script and script share one shell;
// after_script is another.
type GitLabUntrustedFetch struct{ gitlabDetector }

// Name is the detector name used in rule files.
func (GitLabUntrustedFetch) Name() string { return "gitlab_untrusted_fetch" }

// Detect walks the lines of each GitLab job in model order.
func (d GitLabUntrustedFetch) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	return d.detect(ctx, in, func(g gitlabJob, nodes []model.Node, clis []agentCLI, out *DetectOutput) {
		relayed := len(g.relay(nodes)) > 0
		j := &fetchJob{job: g.root, cwd: ".", vars: map[string]string{}, base: map[string]string{}, spec: gitlabFetchSpec(g, relayed)}
		// Job variables are set in every shell of the job.
		for _, kv := range g.env() {
			if _, src := j.taint(kv[1]); src != "" {
				j.base[kv[0]] = src
			}
		}
		maps.Copy(j.vars, j.base)
		hits := j.walk(nodes, g.steps, clis)
		out.Hits = append(out.Hits, hits...)
		// A line the walk could not judge may hold the fetch, the agent call
		// or both: without a hit the job is not assessed, never clean.
		if len(hits) == 0 && j.pending != "" {
			if _, unread := g.agentCall(nodes, nil); unread {
				j.unassessed(reasonUnsupported, detailGitLabLine)
			}
			j.unassessed(j.pending, j.pendingDetail)
		}
		// So may a template that is not resolved.
		if len(hits) == 0 && g.incomplete() {
			j.unassessed(reasonUnsupported, detailGitLabExtends)
		}
		if j.reason != "" {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: g.file, Reason: j.reason, Detail: j.detail})
		}
	})
}

// gitlabFetchSpec reads merge request refs and variables and relayed text;
// before_script and script run in one shell.
func gitlabFetchSpec(g gitlabJob, relayed bool) fetchSpec {
	return fetchSpec{
		named: func(name string) string {
			switch {
			case slices.Contains(gitlabMRVariables, name):
				return refSourceMRVar
			case gitlabRelayed(name):
				return refSourceRelayVar
			}
			return ""
		},
		literal: literalWord(gitlabMRRef, refSourceMRRef),
		shell: func(phase string) string {
			if phase == "before_script" {
				return "script"
			}
			return phase
		},
		hit: func(_ *fetchJob, _ model.Node, i int, line Location, agent string, f untrustedFetch) DetectHit {
			return DetectHit{
				Subject:  i,
				Location: line,
				Related:  []Location{f.loc},
				Evidence: map[string]model.Value{
					"file":           ghaString(g.file),
					"job":            ghaString(stringAt(g.root, "id")),
					"sources":        g.sources(),
					"relayed":        model.NewBool(relayed, model.Loc{}),
					"fetch_command":  ghaString(f.cmd),
					"ref_expression": ghaString(f.ref),
					"checkout_dir":   model.NewNull(model.Loc{}), // null = the agent's directory, which every hit fetched into
					"agent":          ghaString(agent),
					"relay_gate":     ghaString(notAssessed),
				},
			}
		},
	}
}
