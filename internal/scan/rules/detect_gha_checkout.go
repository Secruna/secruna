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
	"sync"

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
	detailCaller   = "the triggers of the workflow's caller are not known"
)

var (
	ghPRCheckout = regexp.MustCompile(`\bgh\s+pr\s+checkout\b[^\n;&|]*`)
	// gitCommand is a git command with its global options, name and arguments.
	gitCommand = regexp.MustCompile(`\bgit((?:\s+-[Cc]\s+(?:"[^"]*"|'[^']*'|[^\s"']+)|\s+--?[a-z][a-z-]*(?:=\S+)?)*)\s+(clone|fetch|checkout|switch)\b([^\n;&|]*)`)
	// pullHead is a pull request's ref in a refspec, with the ref it is stored in.
	pullHead      = regexp.MustCompile(`\bpull/[^/\s]+/(?:head|merge)\b(?::([^\s"']+))?`)
	checkoutMajor = regexp.MustCompile(`^v?([0-9]+)`)
	// workspaceRef is the workspace root at the start of a directory: the
	// context, or the variable as sh, PowerShell and cmd write it.
	workspaceRef = regexp.MustCompile(`^(?:\$\{\{\s*(?i:github\s*(?:\.\s*workspace|\[\s*'workspace'\s*\]))\s*\}\}|\$\{?(?:(?i:env):)?GITHUB_WORKSPACE\}?|%GITHUB_WORKSPACE%)`)
)

// runTextPatterns are the forms that are masked or dropped before a run text
// is read: an expression, its numbered mask and a comment line.
type runTextPatterns struct {
	expression *regexp.Regexp
	masked     *regexp.Regexp
	comment    *regexp.Regexp
}

// runTextForms compiles the forms on first use, not at initialisation
// (guard-runtime §2.1 rule 3).
var runTextForms = sync.OnceValues(func() (*runTextPatterns, error) { //nolint:gochecknoglobals // immutable, compiled once
	return &runTextPatterns{
		expression: regexp.MustCompile(`\$\{\{[^}]*\}\}`),
		masked:     regexp.MustCompile(`\$\{\{([0-9]+)\}\}`),
		comment:    regexp.MustCompile(`(?m)^[ \t]*#[^\n]*$`),
	}, nil
})

// runText returns the compiled forms of a run text.
func runText() *runTextPatterns {
	f, _ := runTextForms() // the error is always nil
	return f
}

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
func (GHAUntrustedCheckout) Version() int { return 5 }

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
	clis     []agentCLI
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
			clis, err := fetchParamsOf(map[string]any{k: name}, lists)
			if err != nil {
				return p, errCheckoutParams
			}
			p.clis = clis
			continue
		}
		if builtin, err := BuiltinDataLists(); err == nil && builtin[name] != nil && slices.Equal(builtin[name].Values(), items) {
			p.headRefs = builtin[name].patterns // compiled when the list was loaded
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
	called := map[string]bool{} // reusable workflows with a caller in the unit
	for i, n := range nodes {
		if n.Kind != "step" {
			continue
		}
		reusable, _ := n.Root().Get("reusable")
		called[stringAt(reusable, "path")] = true
		k := jobKey{n.File, stringAt(n.Root(), "job"), stringAt(reusable, "job")}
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
		hits, reason, detail := checkoutJob(nodes, byJob[k], p, called[k.file])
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

// checkoutJob judges one job (steps are indices into nodes, in order) by the
// triggers of its workflow. It returns the hits and, when the job could not
// be judged, the reason and detail of an unassessed record ("" otherwise).
// called: the workflow has a caller in the unit, whose job is judged with
// the caller's triggers.
func checkoutJob(nodes []model.Node, steps []int, p checkoutParams, called bool) ([]DetectHit, string, string) {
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
	callable := false
	for _, t := range triggers.Items() {
		s, _ := t.Str()
		if s != "" && slices.Contains(p.triggers, s) {
			return checkoutSteps(nodes, steps, p, s)
		}
		callable = callable || slices.Contains(BuiltinListValues("gha_trigger_classes"), s+" reusable")
	}
	if callable && !called {
		if hits, reason, _ := checkoutSteps(nodes, steps, p, ""); len(hits) > 0 || reason != "" {
			return nil, reasonUnsupported, detailCaller
		}
	}
	return nil, "", ""
}

// checkoutSteps walks the steps of one job of a workflow with trigger; the
// results are those of checkoutJob.
func checkoutSteps(nodes []model.Node, steps []int, p checkoutParams, trigger string) ([]DetectHit, string, string) {
	var (
		checkouts []checkoutStep
		hits      []DetectHit
		pending   string // reason of an earlier step that may be a checkout
		reason    string
		w         = checkoutWalk{clis: p.clis}
	)
	for _, i := range steps {
		root := nodes[i].Root()
		isAgent, why := p.agentStep(root)
		if why != "" {
			pending = cmp.Or(pending, why)
			continue
		}
		w.step(root)
		if isAgent {
			best := -1
			for j, c := range checkouts {
				if slices.Contains(w.agents, c.dir) && (best < 0 || checkouts[best].refuses && !c.refuses) {
					best = j
				}
			}
			switch {
			case best >= 0:
				hits = append(hits, checkoutHit(nodes[i], i, trigger, checkouts[best]))
			case pending != "":
				reason = cmp.Or(reason, pending)
			case slices.Contains(w.agents, "") && len(checkouts) > 0:
				reason = cmp.Or(reason, w.unknown)
			}
		}
		// An agent step may also check out the head, for later agent steps.
		found, why := w.checkouts(root, p)
		pending = cmp.Or(pending, why)
		for _, c := range found {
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
		return slices.ContainsFunc(p.clis, func(c agentCLI) bool { return c.program == id }), ""
	}
	return true, ""
}

// checkoutWalk follows the steps of one job. A directory is relative to the
// workspace root, "" when it cannot be judged.
type checkoutWalk struct {
	clis    []agentCLI
	repos   []string    // directories an earlier step or command made a repository
	fetches []headFetch // in order
	count   int         // steps read

	// The results of the current step.
	found   []checkoutStep
	agents  []string // directories in which the step starts an agent
	unknown string   // reason of a directory that cannot be judged
	why     string   // reason of a command that may be a checkout
	moved   bool     // a command changed the directory
	exprs   []string // the expressions of the text, by their number in it
}

// headFetch is a git fetch of a pull request.
type headFetch struct {
	ref  string // the command
	dst  string // the branch it is stored in, "" for FETCH_HEAD only
	dir  string
	step int
}

// step reads one step: the directory of its agent and, for a run step, its
// commands in order.
func (w *checkoutWalk) step(root model.Value) {
	start, why := workingDir(root)
	w.count++
	w.found, w.agents, w.unknown, w.why, w.moved, w.exprs = nil, nil, cmp.Or(why, reasonUnsupported), "", false, nil
	run, _ := root.Get("run")
	if text, ok := run.Str(); ok {
		// An expression is one word, whatever operators and blanks it holds.
		text = runText().expression.ReplaceAllStringFunc(text, func(e string) string {
			w.exprs = append(w.exprs, e)
			return "${{" + strconv.Itoa(len(w.exprs)-1) + "}}"
		})
		text = runText().comment.ReplaceAllString(text, "")
		w.script(strings.ReplaceAll(text, "\\\n", " "), start, 0)
	}
	switch {
	case len(w.agents) > 0:
	case w.moved: // the call is in a form that is not read
		w.agents = []string{""}
	default:
		w.agents = []string{start}
	}
}

// unmask puts the expressions back into a part of the text.
func (w *checkoutWalk) unmask(s string) string {
	masked := runText().masked
	return masked.ReplaceAllStringFunc(s, func(m string) string {
		if n, err := strconv.Atoi(masked.FindStringSubmatch(m)[1]); err == nil && n < len(w.exprs) {
			return w.exprs[n]
		}
		return m
	})
}

// script reads the simple commands of a shell text that starts in dir. The
// directory of a ( … ) ends with it.
func (w *checkoutWalk) script(text, dir string, depth int) {
	var open, pushed []string
	for _, c := range shellCommands(text) {
		seg, opens, closes := ungroup(c.text)
		for range opens {
			open = append(open, dir)
		}
		words := shellWords(seg)
		for len(words) > 0 && (shellKeyword(words[0]) || isAssign(words[0])) {
			words = words[1:]
		}
		if len(words) == 0 {
			words = []string{""}
		}
		switch words[0] {
		case "cd":
			dir, w.moved = w.changeDir(dir, words[1:]), true
		case "pushd":
			pushed = append(pushed, dir)
			dir, w.moved = w.changeDir(dir, words[1:]), true
		case "popd":
			dir, w.moved = "", true
			if k := len(pushed) - 1; k >= 0 && len(words) == 1 {
				dir, pushed = pushed[k], pushed[:k]
			}
		default:
			w.command(seg, unwrapped(words), dir, depth)
		}
		if k := len(open) - closes; closes > 0 && len(open) > 0 {
			k = max(k, 0)
			dir, open = open[k], open[:k]
		}
	}
}

// command reads one simple command that runs in dir: seg is its text, words
// its words without assignments and wrappers.
func (w *checkoutWalk) command(seg string, words []string, dir string, depth int) {
	if isShell(path.Base(words[0])) && depth < maxShellDepth {
		if script, ok := shellScript(words[1:]); ok {
			w.script(script, dir, depth+1)
			return
		}
	}
	if agentOf(runnerCall(words), w.clis) != "" || slices.ContainsFunc(w.clis, func(c agentCLI) bool {
		return strings.Contains(seg, "$("+c.program+" ") || strings.Contains(seg, "`"+c.program+" ")
	}) {
		w.agents = append(w.agents, dir)
	}
	if m := ghPRCheckout.FindString(seg); m != "" {
		w.checkout(checkoutGHPR, m, dir)
	}
	for _, m := range gitCommand.FindAllStringSubmatch(seg, -1) {
		text, args, at := m[0], m[3], w.gitDir(dir, shellWords(m[1]))
		switch m[2] {
		case "clone":
			if at = joinDir(at, cloneDir(shellWords(args))); at != "" {
				w.repos = append(w.repos, at)
			}
		case "fetch":
			if ref := pullHead.FindStringSubmatch(args); ref != nil {
				w.fetches = append(w.fetches, headFetch{ref: text, dst: branchName(ref[1]), dir: at, step: w.count})
			}
		default: // checkout, switch
			w.checkoutFetched(args, at)
		}
	}
}

// changeDir is the directory after cd with args.
func (w *checkoutWalk) changeDir(dir string, args []string) string {
	if len(args) != 1 {
		return ""
	}
	return fromWorkspace(dir, w.unmask(args[0]))
}

// fromWorkspace is the directory arg names when it is relative to dir or
// starts with the workspace root; "" when it cannot be judged.
func fromWorkspace(dir, arg string) string {
	if loc := workspaceRef.FindStringIndex(arg); loc != nil {
		rest := arg[loc[1]:]
		if rest != "" && rest[0] != '/' {
			return ""
		}
		dir, arg = ".", cmp.Or(strings.TrimLeft(rest, "/"), ".")
	}
	return changeDir(dir, []string{arg})
}

// gitDir is the directory in which git works with its global options opts.
func (w *checkoutWalk) gitDir(dir string, opts []string) string {
	for k, o := range opts {
		switch {
		case o == "-C" && k+1 < len(opts):
			dir = w.changeDir(dir, opts[k+1:k+2])
		case strings.HasPrefix(o, "--git-dir") || strings.HasPrefix(o, "--work-tree"):
			return ""
		}
	}
	return dir
}

// checkoutFetched records a git checkout or switch in dir after a fetch of a
// pull request into the same repository. In the step of the fetch every
// checkout counts; in a later step it must name what was fetched.
func (w *checkoutWalk) checkoutFetched(args, dir string) {
	for _, f := range slices.Backward(w.fetches) {
		target := dir
		if f.dir == "" {
			target = ""
		}
		if target != "" && w.repo(f.dir) != w.repo(target) {
			continue
		}
		if f.step != w.count && !strings.Contains(args, "FETCH_HEAD") &&
			!slices.ContainsFunc(shellWords(args), func(a string) bool { return f.dst != "" && branchName(a) == f.dst }) {
			if !strings.ContainsAny(args, "$`") {
				continue
			}
			target = "" // the ref is a value the file does not give
		}
		w.checkout(checkoutFetch, f.ref, target)
		return
	}
}

// branchName is a ref without the prefix of its kind.
func branchName(ref string) string {
	for _, prefix := range []string{"refs/heads/", "refs/remotes/"} {
		ref = strings.TrimPrefix(ref, prefix)
	}
	return ref
}

// checkout records a checkout by a command that runs in dir. git writes the
// whole repository that dir is in; dir itself is kept as a target too,
// because an unread command may have made it a repository of its own.
func (w *checkoutWalk) checkout(kind, ref, dir string) {
	if dir == "" {
		w.why = cmp.Or(w.why, w.unknown)
		return
	}
	c := checkoutStep{kind: kind, ref: strings.TrimSpace(w.unmask(ref)), dir: dir} // clipped by the rule's max_length
	w.found = append(w.found, c)
	if c.dir = w.repo(dir); c.dir != dir {
		w.found = append(w.found, c)
	}
}

// repo is the nearest known repository that holds dir, else dir.
func (w *checkoutWalk) repo(dir string) string {
	for d := dir; ; d = path.Dir(d) {
		if slices.Contains(w.repos, d) {
			return d
		}
		if d == "." || d == "/" {
			return dir
		}
	}
}

// checkouts returns the pull-request checkouts of the step that step read
// last, and the reason why the step, or a part of it, cannot be judged.
func (w *checkoutWalk) checkouts(root model.Value, p checkoutParams) ([]checkoutStep, string) {
	uses, _ := root.Get("uses")
	if uses.IsUnknown() {
		// The file parsed, since the step was modelled: the action is an
		// expression or not text, which is not a parse failure.
		if why := unjudged(uses); why != reasonUnparsed {
			return nil, why
		}
		return nil, reasonUnsupported
	}
	if uses.Kind() == model.KindMap {
		owner, repo := stringAt(uses, "owner"), stringAt(uses, "repo")
		if !strings.EqualFold(owner+"/"+repo, "actions/checkout") {
			return nil, ""
		}
		with, _ := root.Get("with")
		if dir, why := checkoutPath(with); why == "" {
			w.repos = append(w.repos, dir)
		}
		c, why := actionCheckout(root, uses, p)
		if c.kind == "" {
			return nil, why
		}
		return []checkoutStep{c}, why
	}
	run, _ := root.Get("run")
	if _, ok := run.Str(); !ok && run.Kind() != model.KindNull {
		return nil, unjudged(run)
	}
	return w.found, w.why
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
	dir, dirWhy := checkoutPath(with)
	if dirWhy != "" {
		return checkoutStep{}, dirWhy
	}
	c.dir = dir
	if !unsafe && why == "" && stringAt(uses, "ref_kind") == "tag" {
		if m := checkoutMajor.FindStringSubmatch(stringAt(uses, "ref")); m != nil {
			major, err := strconv.Atoi(m[1])
			c.refuses = err == nil && major >= 7
		}
	}
	return c, ""
}

// checkoutPath is the target directory of an actions/checkout step; reason
// is set when it cannot be judged.
func checkoutPath(with model.Value) (dir, reason string) {
	v, _ := with.Get("path")
	return workspaceDir(v)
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
	return workspaceDir(v)
}

// workspaceDir is the directory a path or working-directory names, relative
// to the workspace root ("." for the root itself and for an absent or empty
// value); reason is set when it cannot be judged: a value that is not text,
// an expression, or a directory that is absolute or above the workspace,
// because the file does not say where the runner puts the workspace.
func workspaceDir(v model.Value) (dir, reason string) {
	if v.Kind() == model.KindNull {
		return ".", ""
	}
	s, ok := v.Str()
	if !ok {
		return "", unjudged(v)
	}
	s = cmp.Or(strings.ReplaceAll(strings.TrimSpace(s), `\`, "/"), ".")
	if len(s) > 1 && s[1] == ':' { // a Windows drive
		return "", reasonUnsupported
	}
	if dir = fromWorkspace(".", s); dir == "" {
		return "", reasonUnsupported
	}
	return dir, ""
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
