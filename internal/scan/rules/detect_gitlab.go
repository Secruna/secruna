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
)

// gitlabPlatform is the platform of the nodes of the GitLab CI parser.
const gitlabPlatform = "gitlab-ci"

// The details of the GitLab detectors' unassessed records (fixed text,
// SEC-4).
const (
	detailGitLabSources = "the pipeline sources of an agent job are not derived from the file"
	detailGitLabLine    = "a script line of the job cannot be read"
	detailGitLabInclude = "an include of the pipeline is not resolved"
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
	file     string
	root     model.Value
	pipeline model.Value // root of the ci_pipeline node before the job
	at       int         // position of the job in the node list
	steps    []int       // positions in the node list, in model order
}

// gitlabJobs returns the GitLab jobs in model order and the files of
// pipelines whose model is not complete (an include not resolved). The
// parser emits each job before its steps; only the order within each node
// kind is relied on, so the steps of a job are those that follow the steps
// of the jobs before it, whatever the interleaving of kinds.
func gitlabJobs(nodes []model.Node) ([]gitlabJob, []string) {
	var (
		jobs       []gitlabJob
		incomplete []string
		steps      []int
		pipeline   model.Value
	)
	for i, n := range nodes {
		root := n.Root()
		if stringAt(root, "platform") != gitlabPlatform {
			continue
		}
		switch n.Kind {
		case model.KindCIPipeline:
			pipeline = root
			if done, ok := ghaField(root, "model_complete").Bool(); !ok || !done {
				incomplete = append(incomplete, n.File)
			}
		case model.KindCIJob:
			jobs = append(jobs, gitlabJob{file: n.File, root: root, pipeline: pipeline, at: i})
		case model.KindCIStep:
			steps = append(steps, i)
		}
	}
	k := 0
	for _, i := range steps {
		id := stringAt(nodes[i].Root(), "job")
		for j := k; j < len(jobs); j++ {
			if stringAt(jobs[j].root, "id") == id {
				k = j
				jobs[j].steps = append(jobs[j].steps, i)
				break
			}
		}
	}
	return jobs, incomplete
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

// agentCall returns the first agent call of the job's lines (position and
// program), and whether a line before it could not be read.
func (g gitlabJob) agentCall(nodes []model.Node, clis []agentCLI) (int, string, bool) {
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
				if agent := agentOf(words, clis); agent != "" {
					return i, agent, unread
				}
			}
		}
	}
	return -1, "", unread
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
// model does not derive is not assessed.
type GitLabAgentExposure struct{ gitlabDetector }

// Name is the detector name used in rule files.
func (GitLabAgentExposure) Name() string { return "gitlab_agent_exposure" }

// Detect reports each exposed agent job at its first agent call.
func (d GitLabAgentExposure) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	return d.detect(ctx, in, func(g gitlabJob, nodes []model.Node, clis []agentCLI, out *DetectOutput) {
		i, agent, unread := g.agentCall(nodes, clis)
		if agent == "" {
			if unread {
				out.Unassessed = append(out.Unassessed, Unassessed{Path: g.file, Reason: reasonUnsupported, Detail: detailGitLabLine})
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
			if _, _, unread := g.agentCall(nodes, nil); unread {
				j.unassessed(reasonUnsupported, detailGitLabLine)
			}
			j.unassessed(j.pending, j.pendingDetail)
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
		literal: gitlabMRRef, literalSource: refSourceMRRef,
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
