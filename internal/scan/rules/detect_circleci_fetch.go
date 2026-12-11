// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/secruna/secruna/internal/scan/model"
)

// circleciPlatform is the platform of the nodes of the CircleCI parser.
const circleciPlatform = "circleci"

// The ref sources of circleci_untrusted_fetch (evidence ref_source), and the
// internal source of a job or command parameter, which is never reported.
const (
	refSourceWebhook     = "webhook_body"
	refSourcePipelineArg = "pipeline_parameter"
	refSourceJobArg      = "job_parameter"
)

// The details of the CircleCI detector's unassessed records (fixed text,
// SEC-4).
const (
	detailCircleStep  = "an orb or unresolved step after an untrusted fetch may run an agent"
	detailCircleParam = "a git command with a job or command parameter cannot be judged"
	detailCircleEnv   = "shell state loaded through BASH_ENV cannot be judged"
	detailCircleWork  = "files from an attached workspace cannot be judged"
)

// circlePRMarkers mark a command substitution that reads a pull request:
// the REST resources of GitHub (/pulls) and Bitbucket (/pullrequests), the
// merge requests of GitLab and the code hosts' CLIs.
var circlePRMarkers = []string{"/pull", "/merge_requests", "gh pr ", "glab mr "} //nolint:gochecknoglobals // immutable table

// circleTemplate matches a template whose value is untrusted or not known
// to the file: a pipeline parameter, the custom webhook body, and a job or
// command parameter. It compiles on first use (guard-runtime §2.1 rule 3).
var circleTemplate = sync.OnceValues(func() (*regexp.Regexp, error) { //nolint:gochecknoglobals // immutable, compiled once
	return regexp.Compile(`<<\s*(pipeline\.parameters\.[A-Za-z0-9_-]+|pipeline\.trigger_parameters\.webhook\.body|parameters\.[A-Za-z0-9_-]+)\s*>>`)
})

// circleLiteral is the fetchSpec literal of CircleCI: the first template
// of circleTemplate (passed as tmpl) in text with its source.
func circleLiteral(tmpl *regexp.Regexp) func(string) (int, int, string) {
	return func(text string) (int, int, string) {
		m := tmpl.FindStringSubmatchIndex(text)
		if m == nil {
			return -1, -1, ""
		}
		switch name := text[m[2]:m[3]]; {
		case strings.HasPrefix(name, "pipeline.parameters."):
			return m[0], m[1], refSourcePipelineArg
		case strings.HasPrefix(name, "pipeline.trigger_parameters."):
			return m[0], m[1], refSourceWebhook
		}
		return m[0], m[1], refSourceJobArg
	}
}

// circleWords joins the words of an unquoted template (<< name >>) into
// one word.
func circleWords(words []string) []string {
	var out []string
	for k := 0; k < len(words); k++ {
		w := words[k]
		if i := strings.LastIndex(w, "<<"); i >= 0 && !strings.Contains(w[i:], ">>") {
			for k+1 < len(words) && !strings.Contains(w[i:], ">>") {
				k++
				w += " " + words[k]
			}
		}
		out = append(out, w)
	}
	return out
}

// CircleCIUntrustedFetch is the detector circleci_untrusted_fetch of
// SCN-652: in one CircleCI job, a git fetch, checkout, switch, reset, pull
// or clone whose ref, commit or repository comes from a pipeline parameter,
// the custom webhook body or the pull-request API, into the directory in
// which an agent CLI of a later step of the same job is started. Each run
// step is its own shell; the files a fetch wrote stay for the later steps.
type CircleCIUntrustedFetch struct{}

// Name is the detector name used in rule files.
func (CircleCIUntrustedFetch) Name() string { return "circleci_untrusted_fetch" }

// Version is the detector version.
func (CircleCIUntrustedFetch) Version() int { return 1 }

// Kinds lists the node kinds the detector reads: the ci_job and ci_step
// nodes of the CircleCI parser.
func (CircleCIUntrustedFetch) Kinds() []string {
	return []string{model.KindCIJob, model.KindCIStep}
}

// CheckParams validates the params: agent_clis, the name of a data list of
// "<program> <marker>" entries. Unknown keys are errors.
func (CircleCIUntrustedFetch) CheckParams(params map[string]any, lists DataLists) error {
	_, err := fetchParamsOf(params, lists)
	return err
}

// circleJob is a ci_job node of the CircleCI parser with its step nodes.
type circleJob struct {
	file  string
	root  model.Value
	steps []int // positions in the node list, in model order
}

// circleJobs returns the CircleCI jobs in model order with their steps.
// Only the order within each node kind is relied on: a step belongs to the
// job of its file, workflow and job id (unique within a workflow).
func circleJobs(nodes []model.Node) []circleJob {
	var (
		jobs  []circleJob
		steps []int
	)
	at := map[string]int{}
	key := func(file string, v model.Value, id string) string {
		return file + "\x00" + stringAt(v, "workflow") + "\x00" + stringAt(v, id)
	}
	for i, n := range nodes {
		root := n.Root()
		if stringAt(root, "platform") != circleciPlatform {
			continue
		}
		switch n.Kind {
		case model.KindCIJob:
			if k := key(n.File, root, "id"); !hasKey(at, k) {
				at[k] = len(jobs)
			}
			jobs = append(jobs, circleJob{file: n.File, root: root})
		case model.KindCIStep:
			steps = append(steps, i)
		}
	}
	for _, i := range steps {
		if j, ok := at[key(nodes[i].File, nodes[i].Root(), "job")]; ok {
			jobs[j].steps = append(jobs[j].steps, i)
		}
	}
	return jobs
}

// hasKey reports whether m holds k.
func hasKey(m map[string]int, k string) bool {
	_, ok := m[k]
	return ok
}

// Detect walks the steps of each CircleCI job in model order.
func (CircleCIUntrustedFetch) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	clis, err := fetchParamsOf(in.Params, in.Lists)
	if err != nil {
		return DetectOutput{}, err
	}
	tmpl, err := circleTemplate()
	if err != nil {
		return DetectOutput{}, err
	}
	nodes := in.Nodes.Nodes()
	var out DetectOutput
	for _, c := range circleJobs(nodes) {
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		c.fetch(nodes, clis, tmpl, &out)
	}
	slices.SortStableFunc(out.Hits, CompareHits)
	slices.SortFunc(out.Unassessed, func(a, b Unassessed) int {
		return strings.Compare(a.Path+"\x00"+a.Reason+"\x00"+a.Detail, b.Path+"\x00"+b.Reason+"\x00"+b.Detail)
	})
	out.Unassessed = slices.Compact(out.Unassessed)
	return out, nil
}

// fetch walks the steps of one job: each step starts in the working
// directory with the job's variables and its own.
func (c circleJob) fetch(nodes []model.Node, clis []agentCLI, tmpl *regexp.Regexp, out *DetectOutput) {
	j := &fetchJob{job: c.root, base: map[string]string{}, spec: c.spec(tmpl)}
	taintEnv := func(env model.Value, into map[string]string) {
		for _, m := range env.Members() {
			s, _ := m.Value.Str()
			if _, src := j.taint(s); src != "" {
				into[m.Key] = src
			}
		}
	}
	jobEnv, _ := ghaField(c.root, "reachable_variables").Get("env")
	taintEnv(jobEnv, j.base)
	var hits []DetectHit
	for _, i := range c.steps {
		root := nodes[i].Root()
		if stringAt(root, "uses") == "attach_workspace" {
			j.later(reasonUnsupported, detailCircleWork)
		}
		// The model does not resolve scripts persisted through BASH_ENV.
		// Keep the uncertainty across run steps, just like fetched files.
		for _, m := range shell().varRef.FindAllStringSubmatch(stringAt(root, "run"), -1) {
			if m[1] == "BASH_ENV" || m[2] == "BASH_ENV" {
				j.later(reasonUnsupported, detailCircleEnv)
			}
		}
		if t := stringAt(root, "type"); t != "run" && t != "builtin" && len(j.fetches) > 0 {
			j.unassessed(reasonUnsupported, detailCircleStep)
		}
		j.cwd, j.vars = ".", maps.Clone(j.base)
		stepEnv, _ := root.Get("env")
		taintEnv(stepEnv, j.vars)
		hits = append(hits, j.walk(nodes, []int{i}, clis)...)
	}
	for _, h := range hits {
		// A job or command parameter takes its value where the job or
		// command is used, which the model does not record.
		if s, _ := h.Evidence["ref_source"].Str(); s == refSourceJobArg {
			j.unassessed(reasonUnsupported, detailCircleParam)
			continue
		}
		out.Hits = append(out.Hits, h)
	}
	if j.reason != "" {
		out.Unassessed = append(out.Unassessed, Unassessed{Path: c.file, Reason: j.reason, Detail: j.detail})
	}
}

// spec reads pipeline parameters, the webhook body and pull-request API
// reads; every step is its own shell, which fetch resets.
func (c circleJob) spec(tmpl *regexp.Regexp) fetchSpec {
	return fetchSpec{
		named:   func(string) string { return "" },
		subst:   circlePRMarkers,
		literal: circleLiteral(tmpl), words: circleWords,
		substSource: refSourcePRAPI,
		shell:       func(string) string { return "" },
		hit: func(_ *fetchJob, n model.Node, i int, line Location, agent string, f untrustedFetch) DetectHit {
			workflow, _ := c.root.Get("workflow")
			contexts, _ := c.root.Get("contexts")
			return DetectHit{
				Subject:  i,
				Location: line,
				Related:  []Location{f.loc},
				Evidence: map[string]model.Value{
					"file":              ghaString(n.File),
					"workflow":          workflow,
					"job":               ghaString(stringAt(c.root, "id")),
					"fetch_command":     ghaString(f.cmd),
					"ref_expression":    ghaString(f.ref),
					"ref_source":        ghaString(f.source),
					"checkout_dir":      model.NewNull(model.Loc{}), // null = the agent's directory, which every hit fetched into
					"agent":             ghaString(agent),
					"contexts":          contexts,
					"project_variables": ghaString(notAssessed),
					"webhook_sender":    ghaString(notAssessed),
				},
			}
		},
	}
}
