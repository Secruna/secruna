// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// The checkout kinds of gha_untrusted_checkout (evidence checkout_kind).
const (
	checkoutAction = "actions_checkout"
	checkoutGHPR   = "gh_pr_checkout"
	checkoutFetch  = "git_fetch_pull"
)

// The details of the detector's unassessed records (fixed text, SEC-4).
const (
	detailTriggers = "workflow triggers unknown"
	detailStep     = "a step after a possible pull-request checkout cannot be judged"
)

var (
	ghPRCheckout  = regexp.MustCompile(`\bgh\s+pr\s+checkout\b[^\n;&|]*`)
	gitFetchPull  = regexp.MustCompile(`\bgit\s+fetch\b[^\n;&|]*\bpull/(?:\$\{\{[^}]*\}\}|[^/\s]+)/(?:head|merge)\b[^\n;&|]*`)
	gitCheckout   = regexp.MustCompile(`\bgit\s+(?:checkout|switch)\b`)
	checkoutMajor = regexp.MustCompile(`^v?([0-9]+)`)
	workspaceRef  = regexp.MustCompile(`^(?:\$\{\{\s*github\.workspace\s*\}\}|\$\{?GITHUB_WORKSPACE\}?)`)
)

var errCheckoutParams = errors.New("rules: gha_untrusted_checkout: invalid params")

// GHAUntrustedCheckout is the detector gha_untrusted_checkout of SCN-602
// (scan-engine §4.10): in a workflow with one of the params' triggers,
// a step that checks out the pull-request head into a directory, followed
// later in the same job by an agent step whose working directory is that
// directory. It reads the step nodes of the GHA step producer.
type GHAUntrustedCheckout struct{}

// Name is the detector name used in rule files.
func (GHAUntrustedCheckout) Name() string { return "gha_untrusted_checkout" }

// Version is the detector version.
func (GHAUntrustedCheckout) Version() int { return 3 }

// Kinds lists the node kinds the detector reads.
func (GHAUntrustedCheckout) Kinds() []string { return []string{"step"} }

// CheckParams validates the params: triggers (a non-empty list of event
// names) and head_ref_contexts, agent_actions, agent_clis (names of data
// lists). Unknown keys are errors.
func (GHAUntrustedCheckout) CheckParams(params map[string]any, lists DataLists) error {
	_, err := checkoutParamsOf(params, lists)
	return err
}

type checkoutParams struct {
	triggers []string
	headRefs []*regexp.Regexp
	actions  []string // owner/repo of agent_actions
	clis     []string // programs of agent_clis ("<program> <marker>")
}

func checkoutParamsOf(params map[string]any, lists DataLists) (checkoutParams, error) {
	var p checkoutParams
	listKeys := []string{"agent_actions", "agent_clis", "head_ref_contexts"}
	for _, k := range slices.Sorted(maps.Keys(params)) {
		if k != "triggers" && !slices.Contains(listKeys, k) {
			return p, errCheckoutParams
		}
	}
	trig, ok := params["triggers"].([]any)
	if !ok || len(trig) == 0 {
		return p, errCheckoutParams
	}
	for _, t := range trig {
		s, ok := t.(string)
		if !ok || s == "" {
			return p, errCheckoutParams
		}
		p.triggers = append(p.triggers, s)
	}
	for _, k := range listKeys {
		name, ok := params[k].(string)
		if !ok {
			return p, errCheckoutParams
		}
		items, ok := lists.Get(name)
		if !ok {
			return p, errCheckoutParams
		}
		switch k {
		case "agent_actions":
			p.actions = items
			continue
		case "agent_clis":
			for _, item := range items {
				program, _, _ := strings.Cut(item, " ")
				p.clis = append(p.clis, program)
			}
			continue
		}
		for _, item := range items {
			re, err := regexp.Compile(item)
			if err != nil {
				return p, errCheckoutParams
			}
			p.headRefs = append(p.headRefs, re)
		}
	}
	return p, nil
}

// checkoutStep is a pull-request checkout found in a job.
type checkoutStep struct {
	node    int
	loc     Location
	kind    string
	ref     string
	dir     string
	refuses bool
}

// Detect runs on one unit: step nodes grouped by (workflow file, job) in
// model order, each job walked in step order. The jobs of a local reusable
// workflow are steps of the calling job in the model, but each has its own
// workspace, so they are separate groups.
func (GHAUntrustedCheckout) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	p, err := checkoutParamsOf(in.Params, in.Lists)
	if err != nil {
		return DetectOutput{}, err
	}
	nodes := in.Nodes.Nodes()
	type jobKey struct{ file, job, reusable string }
	var order []jobKey
	byJob := map[jobKey][]int{}
	for i, n := range nodes {
		if n.Kind != "step" {
			continue
		}
		called, _ := n.Root().Get("reusable")
		k := jobKey{n.File, stringAt(n.Root(), "job"), stringAt(called, "job")}
		if _, seen := byJob[k]; !seen {
			order = append(order, k)
		}
		byJob[k] = append(byJob[k], i)
	}
	var out DetectOutput
	for _, k := range order {
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		hits, reason, detail := checkoutJob(nodes, byJob[k], p)
		out.Hits = append(out.Hits, hits...)
		if reason != "" {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: k.file, Reason: reason, Detail: detail})
		}
	}
	slices.SortStableFunc(out.Hits, CompareHits)
	slices.SortFunc(out.Unassessed, func(a, b Unassessed) int {
		return strings.Compare(a.Path+"\x00"+a.Reason+"\x00"+a.Detail, b.Path+"\x00"+b.Reason+"\x00"+b.Detail)
	})
	out.Unassessed = slices.Compact(out.Unassessed)
	return out, nil
}

// unjudged is the not_assessed reason for a value the detector cannot
// judge: the reason of an Unknown when it is one of scan-engine §4.5,
// else rule_skipped (a value that parsed but is not statically known, such
// as an expression, or an Unknown whose cause is not a §4.5 reason).
func unjudged(v model.Value) string {
	if r := v.UnknownReason(); slices.Contains(reasons(), r) {
		return r
	}
	return reasonUnsupported
}

// checkoutJob walks the steps of one job (indices into nodes, in order). It
// returns the hits and, when the job could not be judged, the reason and
// detail of an unassessed record ("" otherwise).
func checkoutJob(nodes []model.Node, steps []int, p checkoutParams) ([]DetectHit, string, string) {
	first := nodes[steps[0]].Root()
	triggers, st := first.Get("workflow_triggers")
	if triggers.IsUnknown() || st != model.StatusFound { // absent is not "no trigger"
		for _, i := range steps {
			if agent, reason := p.agentStep(nodes[i].Root()); agent || reason != "" {
				return nil, unjudged(triggers), detailTriggers
			}
		}
		return nil, "", ""
	}
	trigger := ""
	for _, t := range triggers.Items() {
		if s, ok := t.Str(); ok && slices.Contains(p.triggers, s) {
			trigger = s
			break
		}
	}
	if trigger == "" {
		return nil, "", ""
	}
	var (
		checkouts []checkoutStep
		hits      []DetectHit
		pending   string // reason of an earlier step that may be a checkout
		reason    string
	)
	for _, i := range steps {
		root := nodes[i].Root()
		isAgent, why := p.agentStep(root)
		if why != "" {
			pending = cmp.Or(pending, why)
			continue
		}
		if isAgent {
			dir, dirWhy := workingDir(root)
			best := -1
			for j, c := range checkouts {
				if dirWhy == "" && c.dir == dir && (best < 0 || checkouts[best].refuses && !c.refuses) {
					best = j
				}
			}
			switch {
			case best >= 0:
				hits = append(hits, checkoutHit(nodes[i], i, trigger, checkouts[best]))
			case pending != "":
				reason = cmp.Or(reason, pending)
			case dirWhy != "" && len(checkouts) > 0:
				reason = cmp.Or(reason, dirWhy)
			}
		}
		// An agent step may also check out the head, for later agent steps.
		c, why := checkoutOf(root, p)
		switch {
		case why != "":
			pending = cmp.Or(pending, why)
		case c.kind != "":
			c.node, c.loc = i, stepLocation(nodes[i])
			checkouts = append(checkouts, c)
		}
	}
	if reason != "" {
		return hits, reason, detailStep
	}
	return hits, "", ""
}

// agentStep reports whether a step is an agent step of this rule: the
// producer's is_agent, bounded by the rule's agent_actions (owner/repo of an
// action) and agent_clis (program of a CLI). reason is set when is_agent
// cannot be judged.
func (p checkoutParams) agentStep(root model.Value) (agent bool, reason string) {
	v, _ := root.Get("is_agent")
	b, ok := v.Bool()
	if !ok {
		return false, unjudged(v)
	}
	if !b {
		return false, ""
	}
	a, _ := root.Get("agent")
	id := stringAt(a, "id")
	switch stringAt(a, "kind") {
	case "action":
		return slices.ContainsFunc(p.actions, func(s string) bool { return strings.EqualFold(s, id) }), ""
	case "cli":
		return slices.Contains(p.clis, id), ""
	}
	return true, ""
}

// checkoutOf judges one step: a checkout (kind set), no checkout
// (kind ""), or the reason why the step cannot be judged.
func checkoutOf(root model.Value, p checkoutParams) (checkoutStep, string) {
	uses, _ := root.Get("uses")
	if uses.IsUnknown() {
		// The file parsed, since the step was modelled: the action is an
		// expression or not text, which is not a parse failure.
		if why := unjudged(uses); why != reasonUnparsed {
			return checkoutStep{}, why
		}
		return checkoutStep{}, reasonUnsupported
	}
	if uses.Kind() == model.KindMap {
		owner, repo := stringAt(uses, "owner"), stringAt(uses, "repo")
		if !strings.EqualFold(owner+"/"+repo, "actions/checkout") {
			return checkoutStep{}, ""
		}
		return actionCheckout(root, uses, p)
	}
	run, _ := root.Get("run")
	if run.Kind() == model.KindNull {
		return checkoutStep{}, ""
	}
	text, ok := run.Str()
	if !ok {
		return checkoutStep{}, unjudged(run)
	}
	c := checkoutStep{}
	if m := ghPRCheckout.FindString(text); m != "" {
		c.kind, c.ref = checkoutGHPR, m
	} else if loc := gitFetchPull.FindStringIndex(text); loc != nil && gitCheckout.MatchString(text[loc[1]:]) {
		c.kind, c.ref = checkoutFetch, text[loc[0]:loc[1]]
	}
	if c.kind == "" {
		return c, ""
	}
	c.ref = strings.TrimSpace(c.ref) // clipped by the rule's max_length
	var why string
	c.dir, why = workingDir(root)
	return c, why
}

// actionCheckout judges an actions/checkout step. A with.ref or
// with.repository that is Unknown, a list or a map, and an
// allow-unsafe-pr-checkout that is Unknown or an expression, cannot be
// judged unless another input already makes the step a checkout; an
// unknown unsafe flag never sets checkout_refuses_fork.
func actionCheckout(root, uses model.Value, p checkoutParams) (checkoutStep, string) {
	with, _ := root.Get("with")
	if with.Kind() != model.KindMap {
		return checkoutStep{}, unjudged(with)
	}
	unsafe, why := unsafeFlag(with)
	c := checkoutStep{kind: checkoutAction}
	matched := false
	for _, field := range []string{"ref", "repository"} {
		v, _ := with.Get(field) // absent is null; Unknown is reported as such
		switch v.Kind() {
		case model.KindString:
			if s, _ := v.Str(); s != "" && !matched && headRef(root, "with."+field, s, p.headRefs) {
				c.ref, matched = s, true
			}
		case model.KindUnknown, model.KindList, model.KindMap:
			why = cmp.Or(why, unjudged(v))
		case model.KindNull, model.KindBool, model.KindInt: // a literal, no head ref
		}
	}
	switch {
	case !matched && !unsafe && why != "":
		return checkoutStep{}, why
	case !matched && !unsafe:
		return checkoutStep{}, ""
	}
	c.dir = "."
	if v, _ := with.Get("path"); v.Kind() != model.KindNull {
		s, ok := v.Str()
		if !ok || strings.Contains(s, "${{") {
			return checkoutStep{}, unjudged(v)
		}
		c.dir = normDir(s)
	}
	if !unsafe && why == "" && stringAt(uses, "ref_kind") == "tag" {
		if m := checkoutMajor.FindStringSubmatch(stringAt(uses, "ref")); m != nil {
			major, err := strconv.Atoi(m[1])
			c.refuses = err == nil && major >= 7
		}
	}
	return c, ""
}

// unsafeFlag reads allow-unsafe-pr-checkout: true for the boolean true or
// the text "true"; reason is set for an Unknown, an expression or a list
// or map.
func unsafeFlag(with model.Value) (unsafe bool, reason string) {
	v, _ := with.Get("allow-unsafe-pr-checkout") // absent is null
	if b, ok := v.Bool(); ok {
		return b, ""
	}
	if s, ok := v.Str(); ok {
		if strings.Contains(s, "${{") {
			return false, reasonUnsupported
		}
		return strings.EqualFold(strings.TrimSpace(s), "true"), ""
	}
	switch v.Kind() {
	case model.KindUnknown, model.KindList, model.KindMap:
		return false, unjudged(v)
	case model.KindNull, model.KindBool, model.KindInt, model.KindString:
	}
	return false, ""
}

// headRef reports whether the text of a with field, or a context its
// expressions reference, matches a pattern of gha_head_ref_contexts.
func headRef(root model.Value, field, text string, pats []*regexp.Regexp) bool {
	cands := []string{text}
	exprs, _ := root.Get("expressions")
	for _, e := range exprs.Items() {
		if stringAt(e, "field") != field {
			continue
		}
		ctxs, _ := e.Get("contexts")
		for _, c := range ctxs.Items() {
			if s, ok := c.Str(); ok {
				cands = append(cands, s)
			}
		}
	}
	return slices.ContainsFunc(pats, func(re *regexp.Regexp) bool {
		return slices.ContainsFunc(cands, re.MatchString)
	})
}

// workingDir is a step's working directory, normalised, or "." for the
// workspace root; reason is set when it cannot be judged (an expression, a
// non-text value). An action step (uses:) runs at the workspace root:
// GitHub Actions applies working-directory to run steps only.
func workingDir(root model.Value) (string, string) {
	if uses, _ := root.Get("uses"); uses.Kind() == model.KindMap {
		return ".", ""
	}
	v, _ := root.Get("working_directory")
	if v.Kind() == model.KindNull {
		return ".", ""
	}
	s, ok := v.Str()
	if !ok {
		return "", unjudged(v)
	}
	s = workspaceRef.ReplaceAllString(strings.TrimSpace(s), "")
	if strings.Contains(s, "${{") {
		return "", reasonUnsupported
	}
	return normDir(s), ""
}

// normDir cleans a directory relative to the workspace root ("." is the root).
func normDir(s string) string {
	s = workspaceRef.ReplaceAllString(strings.TrimSpace(s), "")
	return path.Clean("./" + strings.TrimLeft(s, "/"))
}

// stepLocation is the location of a step node: its file, its line and the
// pointer /jobs/<job>/steps/<index>.
func stepLocation(n model.Node) Location {
	root := n.Root()
	idx, _ := root.Get("index")
	i, _ := idx.Int()
	job := strings.ReplaceAll(strings.ReplaceAll(stringAt(root, "job"), "~", "~0"), "/", "~1")
	return Location{Path: n.File, Line: idx.Loc().Line, Pointer: "/jobs/" + job + "/steps/" + strconv.FormatInt(i, 10)}
}

// checkoutHit is the hit of the agent step n (position i) after c.
func checkoutHit(n model.Node, i int, trigger string, c checkoutStep) DetectHit {
	root := n.Root()
	agent, _ := root.Get("agent")
	name := stringAt(agent, "id")
	if stringAt(agent, "kind") == "action" {
		uses, _ := root.Get("uses")
		name = stringAt(uses, "owner") + "/" + stringAt(uses, "repo")
		if ref := stringAt(uses, "ref"); ref != "" {
			name += "@" + ref
		}
	}
	str := func(s string) model.Value { return model.NewString(s, "", model.Loc{}) }
	dir := model.NewNull(model.Loc{}) // the workspace root (catalogue SCN-602)
	if c.dir != "." {
		dir = str(c.dir)
	}
	return DetectHit{
		Subject:  i,
		Location: stepLocation(n),
		Related:  []Location{c.loc},
		Evidence: map[string]model.Value{
			"workflow":                str(n.File),
			"job":                     str(stringAt(root, "job")),
			"trigger":                 str(trigger),
			"checkout_kind":           str(c.kind),
			"checkout_ref_expression": str(c.ref),
			"checkout_path":           dir,
			"checkout_refuses_fork":   model.NewBool(c.refuses, model.Loc{}),
			"agent":                   str(name),
		},
	}
}

// stringAt is the string at key of a map value, "" otherwise.
func stringAt(v model.Value, key string) string {
	x, _ := v.Get(key)
	s, _ := x.Str()
	return s
}
