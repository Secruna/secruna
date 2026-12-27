// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"cmp"
	"context"
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	scanrules "github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/classify"
)

// KindStep is the node kind of one workflow step (scan-engine §3.4).
const KindStep = "step"

// The agent kinds of a step (scan-engine §4.10 definition 2).
const (
	agentAction = "action"
	agentCLI    = "cli"
	agentGHAw   = "gh_aw"
)

// The access gates of definition 5.
const (
	gateWidened       = "widened"
	gateActionDefault = "action_default"
	gateWorkflowIf    = "workflow_if"
	gateNone          = "none"
)

// ghaActionDefaultGate are the agent actions that check the actor's write
// access by default (definition 5; github-actions notes §3.1, §3.4).
var ghaActionDefaultGate = []string{"anthropics/claude-code-action", "openai/codex-action"} //nolint:gochecknoglobals // immutable data list

// ghaAgentCLI is one entry of gha_agent_clis: the program and its
// non-interactive marker, an option (flags) or a first positional argument
// (sub).
type ghaAgentCLI struct {
	program string
	flags   []string
	sub     string
}

// agentCLIs reads the data list gha_agent_clis (definition 2), whose
// values are "<program> <marker>", into one entry per program in list
// order: a marker that starts with "-" is an option, otherwise the first
// positional argument. The list has both the short and the long spelling of
// an option (copilot -p and --prompt, amp -x and --execute): they start the
// same non-interactive run, so reading only one would miss an agent.
func agentCLIs() []ghaAgentCLI {
	var out []ghaAgentCLI
	for _, v := range scanrules.BuiltinListValues("gha_agent_clis") {
		program, marker, _ := strings.Cut(v, " ")
		i := slices.IndexFunc(out, func(c ghaAgentCLI) bool { return c.program == program })
		if i < 0 {
			out, i = append(out, ghaAgentCLI{program: program}), len(out)
		}
		if strings.HasPrefix(marker, "-") {
			out[i].flags = append(out[i].flags, marker)
		} else {
			out[i].sub = marker
		}
	}
	return out
}

// ghaOIDCLogins are the actions (owner/repo) and the input that makes them
// log in with the job's OIDC token: the cloud-role logins of SCN-607.
var ghaOIDCLogins = [][2]string{ //nolint:gochecknoglobals // immutable data list
	{"aws-actions/configure-aws-credentials", "role-to-assume"},
	{"azure/login", "client-id"},
	{"google-github-actions/auth", "workload_identity_provider"},
	{"anthropics/claude-code-action", "anthropic_federation_rule_id"},
	{"anthropics/claude-code-base-action", "anthropic_federation_rule_id"},
}

// ghaCloudRegistries are the lower-case hosts, as path.Match patterns, of the
// cloud providers' container registries (Amazon ECR, Azure, Google), whose
// credentials a cloud role gives. Account, region or name may be an
// expression. A regexp here would be compiled at every start of the binary.
var ghaCloudRegistries = []string{ //nolint:gochecknoglobals // immutable data list
	"*.dkr.ecr.*.amazonaws.com", "*.dkr.ecr.*.amazonaws.com.cn",
	"*.dkr.ecr-fips.*.amazonaws.com", "public.ecr.aws",
	"*.azurecr.io", "*.azurecr.cn", "*.azurecr.us",
	"gcr.io", "*.gcr.io", "*-docker.pkg.dev",
}

var (
	ghaSHARef   = regexp.MustCompile(`^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$`)
	ghaTagRef   = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+){0,2}([-.][0-9A-Za-z.]+)?$`)
	ghaAwHeader = regexp.MustCompile(`(?m)^# gh-aw-metadata:`)
	ghaAssoc    = regexp.MustCompile(`^github\.event\.(comment|issue|review|pull_request)\.author_association$`)
)

// StepInput is what the step producer reads besides the workflow file.
type StepInput struct {
	GHA GHAConfig
	// ReadFile reads a unit-relative file of the unit and returns at most
	// limit+1 bytes of it. It reads local composite actions and local
	// reusable workflows; nil reads nothing (their steps are then Unknown).
	ReadFile func(path string, limit int64) ([]byte, error)
}

// stepEntry is one step to emit, with where it came from.
type stepEntry struct {
	v     *YAMLValue
	index int
	// composite is {path, index} for a step of an expanded local
	// composite action, reusable {path, job} for a step of a local
	// reusable workflow; null otherwise.
	composite, reusable model.Value
	// expanded is composite_expanded: null for a step that is no local
	// action, a boolean, or Unknown when the action could not be read.
	expanded model.Value
	ghAw     bool
	exprs    []GHAField
	// source is the file the step was read from when it is not the
	// workflow itself (source_file); its positions are those of the caller.
	source string
}

// stepGroup is the steps of one job analysed together: root is the
// workflow (for its env), job the job (env), ifs the job-level conditions,
// perms the permissions a called workflow declares for the job, or nil.
type stepGroup struct {
	root, job *YAMLValue
	ifs       []*YAMLValue
	entries   []stepEntry
	perms     *YAMLValue
}

type stepProducer struct {
	ctx      context.Context
	u        UnitInput
	f        FileInput
	in       StepInput
	triggers model.Value
	// reads caches readYAML by path; expanded counts the composite steps
	// expanded so far (maxExpandedSteps) and bound the bytes of the input
	// values bound in them (maxBoundBytes), copied the YAML nodes, input
	// definitions and inherited variables copied for them (MaxYAMLNodes), and
	// listed the steps outside composite actions (maxListedSteps).
	reads    map[string]localFile
	listed   int
	expanded int
	bound    int
	copied   int
	// diags are the diagnostics of the local files.
	diags []Diagnostic
}

// ModelWorkflowSteps builds the nodes of ModelWorkflow, adds agent_steps
// and oidc_login_steps to every job node, and appends one step node per
// step (scan-engine §3.4, §4.10 definitions 2, 5 and 7). Local composite
// actions are expanded inline one level deep with their inputs bound to the
// caller's with; the steps of a local reusable workflow are steps of the
// calling job, analysed with the caller's triggers. Remote actions and
// workflows are not fetched. A local file that cannot be read makes the
// calling step's is_agent and the job's agent_steps Unknown, and a diagnostic
// names it.
func ModelWorkflowSteps(ctx context.Context, u UnitInput, f FileInput, in StepInput) (out Produced) {
	out = modelWorkflow(ctx, u, f, in.GHA)
	for i := range out.Unparsed {
		out.Unparsed[i].Kinds = append(out.Unparsed[i].Kinds, KindStep)
	}
	doc, _ := YAML(ctx, Input{Unit: u.ID, Path: f.Path, Data: f.Data})
	bodies := map[string][]*YAMLValue{}
	defer func() {
		var root *YAMLValue
		if doc != nil {
			root = doc.Root
		}
		out = addCIWorkflow(out, root, bodies)
	}()
	if doc == nil || doc.Root == nil || doc.Root.Kind != YAMLMap || len(out.Nodes) == 0 {
		return out
	}
	jobs := yamlMember(doc.Root, "jobs")
	if jobs == nil || jobs.Kind != YAMLMap {
		return out
	}
	sp := &stepProducer{ctx: ctx, u: u, f: f, in: in, triggers: nodeField(out.Nodes[0], "triggers")}
	jobAt := map[string]int{}
	for i, n := range out.Nodes {
		if id, ok := nodeField(n, "id").Str(); ok && n.Kind == KindJob {
			jobAt[id] = i
		}
	}
	lock := strings.HasSuffix(f.Path, ".lock.yml") && ghaAwHeader.Match(f.Data)
	var steps []model.Node
	unparsed := false
	for _, m := range jobs.Members {
		ji, ok := jobAt[m.Name]
		if !ok || m.Value.Kind != YAMLMap {
			continue
		}
		groups, called, known := sp.jobGroups(doc.Root, m.Value)
		bodies[m.Name] = localBodies(called, groups)
		if lock && m.Name == "agent" && len(groups) == 1 {
			markGHAw(groups[0].entries)
		}
		var agents, oidc []int
		agentUnknown := !known
		for _, g := range groups {
			for _, e := range g.entries {
				n, isAgent, login := sp.stepNode(m.Name, out.Nodes[ji], g, e)
				steps = append(steps, n)
				b, ok := isAgent.Bool()
				agentUnknown = agentUnknown || !ok
				if ok && b {
					agents = append(agents, e.index)
				}
				if login {
					oidc = append(oidc, e.index)
				}
			}
		}
		agentList, oidcList := intList(agents), intList(oidc)
		if agentUnknown {
			agentList = model.NewUnknown(reasonUnparsed, model.Loc{})
		}
		if !known {
			oidcList, unparsed = model.NewUnknown(reasonUnparsed, model.Loc{}), true
		}
		out.Nodes[ji].Fields = append(out.Nodes[ji].Fields,
			model.Member{Key: "agent_steps", Value: agentList}, model.Member{Key: "oidc_login_steps", Value: oidcList})
	}
	if unparsed {
		out.Unparsed = append(out.Unparsed, Unparsed{Unit: u.ID, Path: f.Path, Kinds: []string{KindStep}})
	}
	out.Nodes = append(out.Nodes, steps...)
	out.Diagnostics = append(out.Diagnostics, sp.diags...)
	return out
}

// jobGroups returns the step groups of one job: its own steps, or the jobs
// of the local reusable workflow it calls, and that workflow (nil without
// one). known is false when a step or the called workflow could not be read.
func (sp *stepProducer) jobGroups(root, job *YAMLValue) ([]stepGroup, *YAMLValue, bool) {
	null := model.NewNull(model.Loc{})
	ifs := []*YAMLValue{yamlMember(job, "if")}
	if uses := yamlMember(job, "uses"); uses != nil {
		if uses.Kind != YAMLString || !strings.HasPrefix(uses.Text, "./") {
			return nil, nil, uses.Kind == YAMLString // remote: not fetched
		}
		return sp.reusableGroups(job, uses, ifs)
	}
	steps := yamlMember(job, "steps")
	if steps == nil {
		return nil, nil, true
	}
	entries, known := sp.entries(steps, 0, null, "")
	analyse(root, job, entries)
	return []stepGroup{{root: root, job: job, ifs: ifs, entries: entries}}, nil, known
}

// localBodies returns the YAML that a job runs from other local files: the
// called workflow and the composite steps of its groups, inputs bound.
func localBodies(called *YAMLValue, groups []stepGroup) []*YAMLValue {
	var out []*YAMLValue
	if called != nil {
		out = append(out, called)
	}
	for _, g := range groups {
		for _, e := range g.entries {
			if e.composite.Kind() == model.KindMap {
				out = append(out, e.v)
			}
		}
	}
	return out
}

// analyse fills the expression analysis of each entry, with the env scope
// of root and job.
func analyse(root, job *YAMLValue, entries []stepEntry) {
	vals := make([]*YAMLValue, len(entries))
	for i, e := range entries {
		vals[i] = e.v
	}
	synthetic := &YAMLValue{Kind: YAMLMap, Members: []YAMLMember{{Name: "steps", Value: &YAMLValue{Kind: YAMLSeq, Elems: vals}}}}
	if env := yamlMember(job, "env"); env != nil {
		synthetic.Members = append(synthetic.Members, YAMLMember{Name: "env", Value: env})
	}
	for _, s := range AnalyzeGHAJob(root, synthetic).Steps {
		entries[s.Index].exprs = s.Fields
	}
}

// markGHAw marks the agent step of a gh-aw lock file's agent job: the step
// with id agentic_execution, else the job's last step.
func markGHAw(entries []stepEntry) {
	for i, e := range entries {
		if id := yamlMember(e.v, "id"); id != nil && id.Text == "agentic_execution" {
			entries[i].ghAw = true
			return
		}
	}
	if len(entries) > 0 {
		entries[len(entries)-1].ghAw = true
	}
}

// stepNode builds the step node of e; it returns the node, its is_agent
// and whether the step is an OIDC login.
func (sp *stepProducer) stepNode(jobID string, job model.Node, g stepGroup, e stepEntry) (model.Node, model.Value, bool) {
	st := e.v
	l := model.Loc{Line: st.Pos.Line, Col: st.Pos.Column}
	uses, ownerRepo := usesValue(yamlMember(st, "uses"))
	with := yamlMember(st, "with")
	run := optional(yamlMember(st, "run"))
	agent, isAgent, gate, fallback := sp.agentOf(e, ownerRepo, with, g.ifs)
	login := loginStep(ownerRepo, with)
	n := commonNode(sp.u, sp.f, KindStep)
	n.Fields = []model.Member{
		{Key: "workflow", Value: str(sp.f.Path)},
		{Key: "job", Value: str(jobID)},
		{Key: "index", Value: model.NewInt(int64(e.index), l)},
		{Key: "id", Value: optional(yamlMember(st, "id"))},
		{Key: "name", Value: optional(yamlMember(st, "name"))},
		{Key: "if", Value: optional(yamlMember(st, "if"))},
		{Key: "uses", Value: uses},
		{Key: "unpinned_actions", Value: unpinnedActions(uses)},
		{Key: "with", Value: envMap(with)},
		{Key: "env", Value: envMap(yamlMember(st, "env"))},
		{Key: "run", Value: run},
		{Key: "run_dangerous_patterns", Value: workflowRunPatterns(run)},
		{Key: "working_directory", Value: workingDirectory(g, e)},
		{Key: "is_agent", Value: isAgent},
		{Key: "agent", Value: agent},
		{Key: "access_gate", Value: gate},
		{Key: "parse_fallback", Value: model.NewBool(fallback, l)},
		{Key: "expressions", Value: expressionList(e.exprs, l)},
		{Key: "secrets_referenced", Value: secretNames(e.exprs)},
		{Key: "job_permissions_effective", Value: calledPermissions(nodeField(job, "permissions_effective"), g.perms)},
		{Key: "workflow_triggers", Value: sp.triggers},
		{Key: "job_reachable_secrets", Value: nodeField(job, "reachable_secrets")},
		{Key: "job_secrets_inherit", Value: nodeField(job, "secrets_inherit")},
		{Key: "composite", Value: e.composite},
		{Key: "composite_expanded", Value: e.expanded},
		{Key: "reusable", Value: e.reusable},
		{Key: "source_file", Value: sourceFile(e.source)},
	}
	return n, isAgent, login
}

// workingDirectory is the working-directory of a step. A run step without one
// has that of defaults.run of its job, else of its workflow; GitHub applies
// the defaults neither to a step with uses nor inside a composite action.
// Defaults that are not a mapping are Unknown.
func workingDirectory(g stepGroup, e stepEntry) model.Value {
	set := func(v *YAMLValue) bool {
		return v != nil && v.Kind != YAMLNull && (v.Kind != YAMLString || v.Text != "")
	}
	own := yamlMember(e.v, "working-directory")
	if set(own) || yamlMember(e.v, "run") == nil || e.composite.Kind() == model.KindMap {
		return optional(own)
	}
	for _, level := range []*YAMLValue{g.job, g.root} {
		defaults := yamlMember(level, "defaults")
		run := yamlMember(defaults, "run")
		for _, v := range []*YAMLValue{defaults, run} {
			if set(v) && v.Kind != YAMLMap {
				return model.NewUnknown(reasonUnparsed, model.Loc{Line: v.Pos.Line, Col: v.Pos.Column})
			}
		}
		if dir := yamlMember(run, "working-directory"); set(dir) {
			return optional(dir)
		}
	}
	return optional(own)
}

// loginStep reports whether a step is a cloud-role or registry login
// (SCN-607). A registry counts when it is a cloud provider's: ghcr.io and
// Docker Hub take a token or password that is not from the OIDC token, and a
// registry that is only an expression is not known to be a cloud one.
func loginStep(ownerRepo string, with *YAMLValue) bool {
	switch ownerRepo {
	case "aws-actions/amazon-ecr-login":
		return true
	case "docker/login-action":
		registry := yamlMember(with, "registry")
		if registry == nil || registry.Kind != YAMLString {
			return false
		}
		host := strings.ToLower(strings.TrimSpace(registry.Text))
		if _, rest, ok := strings.Cut(host, "://"); ok {
			host = rest
		}
		host, _, _ = strings.Cut(host, "/")
		return slices.ContainsFunc(ghaCloudRegistries, func(pattern string) bool {
			ok, err := path.Match(pattern, host)
			return err == nil && ok
		})
	}
	return slices.ContainsFunc(ghaOIDCLogins, func(o [2]string) bool {
		return o[0] == ownerRepo && yamlMember(with, o[1]) != nil
	})
}

// agentOf applies definition 2 and, for an agent step, definition 5. fallback
// is parse_fallback: the agent was read from the lines of a run script that
// does not parse, where a line may be part of a string or a here-document, so
// that a finding on the step has confidence medium at most.
func (sp *stepProducer) agentOf(e stepEntry, ownerRepo string, with *YAMLValue, ifs []*YAMLValue) (agent, isAgent, gate model.Value, fallback bool) {
	null := model.NewNull(model.Loc{})
	if e.expanded.IsUnknown() {
		u := model.NewUnknown(e.expanded.UnknownReason(), model.Loc{})
		return u, u, u, false
	}
	kind, id := "", ""
	switch {
	case e.ghAw:
		kind, id = agentGHAw, "gh-aw"
	case slices.Contains(scanrules.BuiltinListValues("gha_agent_actions"), ownerRepo):
		kind, id = agentAction, ownerRepo
	default:
		if run := yamlMember(e.v, "run"); run != nil {
			if run.Kind == YAMLMap || run.Kind == YAMLSeq {
				u := model.NewUnknown(reasonUnparsed, model.Loc{})
				return u, u, u, false
			}
			var known bool
			kind = agentCLI
			if id, known, fallback = cliAgent(run.Text); !known {
				u := model.NewUnknown(reasonUnparsed, model.Loc{})
				return u, u, u, false
			}
		}
	}
	if id == "" {
		return null, model.NewBool(false, model.Loc{}), null, false
	}
	agent = model.NewMap([]model.Member{{Key: "kind", Value: str(kind)}, {Key: "id", Value: str(id)}}, model.Loc{})
	return agent, model.NewBool(true, model.Loc{}), str(accessGate(kind, ownerRepo, with, append(slices.Clone(ifs), yamlMember(e.v, "if")))), fallback
}

// accessGate is definition 5 for one agent step.
func accessGate(kind, ownerRepo string, with *YAMLValue, ifs []*YAMLValue) string {
	if kind == agentAction {
		// A string matches exactly; a YAML boolean (true, True, TRUE, …)
		// matches its value, as the model and SCN-603 read it.
		equals := func(key, value string) bool {
			v := yamlMember(with, key)
			return v != nil && (v.Kind == YAMLString && v.Text == value || v.Kind == YAMLBool && strings.EqualFold(v.Text, value))
		}
		if ownerRepo == "anthropics/claude-code-action" && (yamlMember(with, "allowed_non_write_users") != nil ||
			equals("allowed_bots", "*") || equals("allow_fork_prs", "true") || equals("restrict_untrusted_prs", "false")) ||
			ownerRepo == "openai/codex-action" && (equals("allow-users", "*") || equals("allow-bots", "true")) {
			return gateWidened
		}
		if slices.Contains(ghaActionDefaultGate, ownerRepo) {
			return gateActionDefault
		}
	}
	for _, c := range ifs {
		if c != nil && c.Kind != YAMLMap && c.Kind != YAMLSeq && ifGates(c.Text) {
			return gateWorkflowIf
		}
	}
	return gateNone
}

// ifGates credits only conditions whose truth requires a recognised gate.
// It parses the whole condition: interpolation fragments, malformed syntax
// and unsupported forms cannot supply gate evidence (definition 5).
func ifGates(cond string) bool {
	cond = strings.TrimSpace(cond)
	toks, end, err := lexGHA(cond, 0, false)
	if strings.HasPrefix(cond, "${{") {
		toks, end, err = lexGHA(cond, 3, true)
	}
	if err != nil || end != len(cond) {
		return false
	}
	p := gateParser{toks: toks}
	v := p.expression(1, 0)
	return !p.invalid && p.at == len(toks) && v.gated
}

// gateValue keeps literal/path identity only for direct operands. Boolean
// operations and arbitrary functions must not leak a nested gate or literal.
type gateValue struct {
	gated   bool
	path    string
	literal *string
	roles   bool // a nonempty literal JSON array containing only trusted roles
}

type gateParser struct {
	toks    []GHAToken
	at      int
	invalid bool
}

func gatePrecedence(t GHAToken) int {
	if t.Kind == GHATokOp {
		switch t.Text {
		case "||":
			return 1
		case "&&":
			return 2
		case "==", "!=":
			return 3
		case "<", "<=", ">", ">=":
			return 4
		}
	}
	return 0
}

// expression uses precedence climbing. Every OR alternative must require
// a gate; either AND operand may require it. Negation is never credited.
func (p *gateParser) expression(minPrec, depth int) gateValue {
	if depth >= 64 || p.at >= len(p.toks) {
		p.invalid = true
		return gateValue{}
	}
	left := p.operand(depth)
	for !p.invalid && p.at < len(p.toks) {
		op := p.toks[p.at]
		prec := gatePrecedence(op)
		if prec < minPrec {
			break
		}
		p.at++
		right := p.expression(prec+1, depth+1)
		gated := false
		switch op.Text {
		case "||":
			gated = left.gated && right.gated
		case "&&":
			gated = left.gated || right.gated
		case "==":
			gated = gateEquality(left, right) || gateEquality(right, left)
		}
		left = gateValue{gated: gated}
	}
	return left
}

func (p *gateParser) take(op string) bool {
	if !isOp(p.toks, p.at, op) {
		return false
	}
	p.at++
	return true
}

func (p *gateParser) operand(depth int) gateValue {
	if p.take("!") {
		p.expression(5, depth+1)
		return gateValue{}
	}
	if p.take("(") {
		v := p.expression(1, depth+1)
		if !p.take(")") {
			p.invalid = true
		}
		return v
	}
	t := p.toks[p.at]
	p.at++
	if t.Kind == GHATokString {
		return gateValue{literal: &t.Text}
	}
	if t.Kind != GHATokIdent {
		p.invalid = true
		return gateValue{}
	}
	if p.take("(") {
		var args []gateValue
		if !p.take(")") {
			for !p.invalid {
				args = append(args, p.expression(1, depth+1))
				if p.take(")") {
					break
				}
				if !p.take(",") {
					p.invalid = true
				}
			}
		}
		return gateFunction(t.Text, args)
	}
	path := strings.ToLower(t.Text)
	for p.take(".") {
		if p.at >= len(p.toks) || p.toks[p.at].Kind != GHATokIdent {
			p.invalid = true
			break
		}
		path += "." + strings.ToLower(p.toks[p.at].Text)
		p.at++
	}
	return gateValue{path: path}
}

func gateEquality(path, lit gateValue) bool {
	return lit.literal != nil && (path.path == "github.actor" ||
		ghaAssoc.MatchString(path.path) && gateRole(*lit.literal))
}

func gateRole(s string) bool {
	return slices.Contains([]string{"OWNER", "MEMBER", "COLLABORATOR"}, strings.ToUpper(s))
}

func gateFunction(name string, args []gateValue) gateValue {
	switch strings.ToLower(name) {
	case "fromjson":
		if len(args) == 1 && args[0].literal != nil {
			var roles []string
			if json.Unmarshal([]byte(*args[0].literal), &roles) == nil && len(roles) > 0 {
				return gateValue{roles: !slices.ContainsFunc(roles, func(s string) bool { return !gateRole(s) })}
			}
		}
	case "contains":
		if len(args) == 2 {
			return gateValue{gated: args[0].roles && ghaAssoc.MatchString(args[1].path)}
		}
	}
	return gateValue{}
}

// agentPackages maps the package that a runner such as npx starts to the
// program it installs.
var agentPackages = map[string]string{ //nolint:gochecknoglobals // immutable data list
	"@anthropic-ai/claude-code": "claude",
	"@github/copilot":           "copilot",
	"@google/gemini-cli":        "gemini",
	"@openai/codex":             "codex",
	"@sourcegraph/amp":          "amp",
	"aider-chat":                "aider",
	"opencode-ai":               "opencode",
}

// cliAgent returns the agent CLI that a run script invokes with its
// non-interactive marker, or "". Expressions are replaced by a word before
// the shell parse, and wrappers (sudo, env, sh -c) are removed; a script that
// does not parse is split into lines and words. known is false when no agent
// CLI is found but the script names one where it could not be read; fallback is
// true when the CLI was found in such a split.
func cliAgent(run string) (id string, known, fallback bool) {
	text := ghaExpression.ReplaceAllString(run, "GHA_EXPR")
	clis := agentCLIs()
	effective, err := classify.Unwrap(text)
	if err == nil {
		id, known = effectiveAgent(clis, effective)
		return id, known, false
	}
	var segs [][]string
	if parsed, err := classify.Parse(text); err == nil {
		for _, s := range parsed.Segments {
			segs = append(segs, append([]string{s.Program}, s.Args...))
		}
	} else {
		fallback = true
		for _, line := range strings.Split(text, "\n") {
			if w := strings.Fields(line); len(w) > 0 {
				segs = append(segs, w)
			}
		}
	}
	for _, s := range segs {
		if id := invokedAgent(clis, s); id != "" {
			return id, true, fallback
		}
	}
	return "", !namesAgent(clis, text), false
}

// effectiveAgent is cliAgent for unwrapped commands. A wrapper whose options
// are not understood hides its command.
func effectiveAgent(clis []ghaAgentCLI, cmds []classify.Effective) (id string, known bool) {
	known = true
	for _, c := range cmds {
		if id := invokedAgent(clis, append([]string{c.Word}, c.Args...)); id != "" {
			return id, true
		}
		id, k := effectiveAgent(clis, c.Inner)
		if id != "" {
			return id, true
		}
		known = known && k && (c.Form != classify.FormAlone || !namesAgent(clis, strings.Join(c.Args, " ")))
	}
	return "", known
}

// invokedAgent returns the agent CLI that the command words run with its
// marker, directly or through a package runner, or "".
func invokedAgent(clis []ghaAgentCLI, words []string) string {
	program, args := programBase(words[0]), words[1:]
	for _, r := range scanrules.BuiltinListValues("package_runners") {
		rw := strings.Fields(r)
		if program == rw[0] && len(words) >= len(rw) && slices.Equal(words[1:len(rw)], rw[1:]) {
			program, args = runnerProgram(words[len(rw):])
			break
		}
	}
	for _, c := range clis {
		if program == c.program && c.marked(args) {
			return c.program
		}
	}
	return ""
}

// runnerProgram returns the program that a package runner starts and its
// arguments, given the words after the runner.
func runnerProgram(words []string) (string, []string) {
	for i := 0; i < len(words); i++ {
		w := words[i]
		if slices.Contains([]string{"-p", "--package", "--from", "--with", "--spec", "--python"}, w) {
			i++ // the option's value
			continue
		}
		if strings.HasPrefix(w, "-") {
			continue
		}
		if at := strings.LastIndexByte(w, '@'); at > 0 {
			w = w[:at]
		}
		if p, ok := agentPackages[strings.ToLower(w)]; ok {
			w = p
		}
		return w, words[i+1:]
	}
	return "", nil
}

// namesAgent reports whether text has the name of an agent CLI or of its
// package as a word.
func namesAgent(clis []ghaAgentCLI, text string) bool {
	for p := range agentPackages {
		if strings.Contains(text, p) {
			return true
		}
	}
	words := strings.FieldsFunc(text, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_'
	})
	return slices.ContainsFunc(words, func(w string) bool {
		return slices.ContainsFunc(clis, func(c ghaAgentCLI) bool { return w == c.program })
	})
}

// sourceFile is source_file: the file a step taken from a local composite
// action or reusable workflow was read from, null for the workflow's own.
func sourceFile(source string) model.Value {
	if source == "" {
		return model.NewNull(model.Loc{})
	}
	return str(source)
}

// marked reports whether args carry the CLI's non-interactive marker before
// any "--". A word after an option may be the option's value, so the search
// for the subcommand goes on behind it.
func (c ghaAgentCLI) marked(args []string) bool {
	if i := slices.Index(args, "--"); i >= 0 {
		args = args[:i]
	}
	if c.sub != "" {
		for i, a := range args {
			if a == c.sub {
				return true
			}
			if !strings.HasPrefix(a, "-") && (i == 0 || !strings.HasPrefix(args[i-1], "-") || strings.Contains(args[i-1], "=")) {
				return false
			}
		}
		return false
	}
	return slices.ContainsFunc(args, func(a string) bool {
		return slices.ContainsFunc(c.flags, func(f string) bool {
			if strings.HasPrefix(f, "--") {
				return a == f || strings.HasPrefix(a, f+"=")
			}
			return strings.HasPrefix(a, f) || shortCluster(a) && strings.Contains(a, f[1:])
		})
	})
}

// shortCluster reports whether a is one or more short options in one word (-pv).
func shortCluster(a string) bool {
	letters, ok := strings.CutPrefix(a, "-")
	return ok && letters != "" && !strings.ContainsFunc(letters, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
	})
}

// usesValue converts a step's uses into {owner, repo, path, ref, ref_kind}
// (producer rule 1) and returns the lowercase owner/repo ("" for none).
func usesValue(v *YAMLValue) (model.Value, string) {
	if v == nil {
		return model.NewNull(model.Loc{}), ""
	}
	l := model.Loc{Line: v.Pos.Line, Col: v.Pos.Column}
	if v.Kind != YAMLString || strings.Contains(v.Text, "${{") {
		return model.NewUnknown(reasonUnparsed, l), ""
	}
	null := model.NewNull(l)
	mk := func(owner, repo, p, ref model.Value, kind string) model.Value {
		return model.NewMap([]model.Member{
			{Key: "owner", Value: owner},
			{Key: "repo", Value: repo},
			{Key: "path", Value: p},
			{Key: "ref", Value: ref},
			{Key: "ref_kind", Value: model.NewString(kind, "", l)},
		}, l)
	}
	s := strings.TrimSpace(v.Text)
	switch {
	case strings.HasPrefix(s, "./"):
		return mk(null, null, str(s), null, "local"), ""
	case strings.HasPrefix(s, "docker://"):
		return mk(null, null, str(strings.TrimPrefix(s, "docker://")), null, "docker"), ""
	}
	name, ref, hasRef := strings.Cut(s, "@")
	parts := strings.SplitN(name, "/", 3)
	owner, repo, p, refV, kind, ownerRepo := null, null, null, null, "unknown", ""
	if len(parts) >= 2 {
		owner, repo, ownerRepo = str(parts[0]), str(parts[1]), strings.ToLower(parts[0]+"/"+parts[1])
	}
	if len(parts) == 3 {
		p = str(parts[2])
	}
	if hasRef {
		refV, kind = str(ref), refKind(ref)
	}
	return mk(owner, repo, p, refV, kind), ownerRepo
}

// unpinnedActions is unpinned_actions: a list with the step's uses unless it
// is pinned, which a commit SHA, a local path (./path) and an image digest
// are. It is null without uses and Unknown when uses is.
func unpinnedActions(uses model.Value) model.Value {
	if uses.Kind() != model.KindMap {
		return uses // null or Unknown
	}
	text := func(key string) string {
		v, _ := uses.Get(key)
		s, _ := v.Str()
		return s
	}
	kind := text("ref_kind")
	if kind == "sha" || kind == "local" || kind == "docker" && hasImageDigest(text("path")) {
		return model.NewList(nil, uses.Loc())
	}
	return model.NewList([]model.Value{uses}, uses.Loc())
}

// hasImageDigest reports whether an image reference ends in @sha256: and 64
// lower-case hexadecimal characters.
func hasImageDigest(image string) bool {
	i := strings.LastIndex(image, "@sha256:")
	if i < 0 {
		return false
	}
	digest := image[i+len("@sha256:"):]
	return len(digest) == 64 && strings.Trim(digest, "0123456789abcdef") == ""
}

// refKind is producer rule 1.
func refKind(ref string) string {
	switch {
	case ghaSHARef.MatchString(ref):
		return "sha"
	case ghaTagRef.MatchString(ref):
		return "tag"
	case slices.Contains(scanrules.BuiltinListValues("gha_branch_like_refs"), ref):
		return "branch"
	}
	return "unknown"
}

// expressionList converts the analysed fields of a step to
// expressions[]{field, sink, text, contexts[], untrusted}.
func expressionList(fields []GHAField, l model.Loc) model.Value {
	var items []model.Value
	for _, f := range fields {
		for _, e := range f.Expressions {
			ctxs := make([]string, len(e.Contexts))
			for i, c := range e.Contexts {
				ctxs[i] = c.Path
			}
			items = append(items, model.NewMap([]model.Member{
				{Key: "field", Value: str(f.Field)},
				{Key: "sink", Value: str(f.Sink)},
				{Key: "text", Value: model.NewString(e.Text, "", l)},
				{Key: "contexts", Value: strList(ctxs)},
				{Key: "untrusted", Value: model.NewBool(e.Untrusted, l)},
			}, l))
		}
	}
	return model.NewList(items, l)
}

// secretNames lists the secret names that the expressions of a step
// reference, as written, sorted and distinct without regard to case (GitHub
// secret names are case-insensitive). Names only: no secret is resolved.
func secretNames(fields []GHAField) model.Value {
	var names []string
	for _, f := range fields {
		for _, e := range f.Expressions {
			for _, c := range e.Contexts {
				if c.Name != "" {
					names = append(names, c.Name)
				}
			}
		}
	}
	slices.SortFunc(names, func(a, b string) int {
		return cmp.Or(strings.Compare(strings.ToLower(a), strings.ToLower(b)), strings.Compare(a, b))
	})
	names = slices.CompactFunc(names, strings.EqualFold)
	return strList(names)
}

// intList converts step indices, sorted and distinct.
func intList(is []int) model.Value {
	slices.Sort(is)
	is = slices.Compact(is)
	items := make([]model.Value, len(is))
	for i, n := range is {
		items[i] = model.NewInt(int64(n), model.Loc{})
	}
	return model.NewList(items, model.Loc{})
}
