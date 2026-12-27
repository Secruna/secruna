// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/classify"
)

// ghaExposure joins the workflow model of scan-engine §4.10.
type ghaExposure struct{}

func (ghaExposure) Name() string    { return "gha_agent_exposure" }
func (ghaExposure) Version() int    { return 2 }
func (ghaExposure) Kinds() []string { return []string{"workflow", "job", "step"} }
func (ghaExposure) CheckParams(params map[string]any, _ DataLists) error {
	if len(params) != 0 {
		return errors.New("rules: gha_agent_exposure accepts no parameters")
	}
	return nil
}

func (ghaExposure) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	var out DetectOutput
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if in.Nodes == nil {
		return out, nil
	}
	expression, err := ghaRunExpression()
	if err != nil {
		return out, err
	}
	unknown := func(path string) {
		out.Unassessed = append(out.Unassessed, Unassessed{Path: path, Reason: reasonUnparsed})
	}
	type jobKey struct{ file, id string }
	nodes := in.Nodes.Nodes()
	jobs, steps := map[string][]model.Node{}, map[jobKey][]int{}
	for i, n := range nodes {
		switch n.Kind {
		case "job":
			jobs[n.File] = append(jobs[n.File], n)
		case "step":
			k := jobKey{n.File, ghaText(ghaField(n.Root(), "job"))}
			steps[k] = append(steps[k], i)
		}
	}
	for _, wf := range in.Nodes.ByKind("workflow") {
		classes := ghaField(wf.Root(), "trigger_classes")
		if classes.IsUnknown() {
			unknown(wf.File)
			continue
		}
		if !slices.ContainsFunc(classes.Items(), func(v model.Value) bool { return ghaText(v) == "priv_untrusted" }) {
			continue
		}
		for _, job := range jobs[wf.File] {
			j := job.Root()
			id := ghaField(j, "id")
			if ghaField(j, "agent_steps").IsUnknown() {
				unknown(job.File)
			}
			names := ghaField(j, "reachable_secrets")
			if inherit, _ := ghaField(j, "secrets_inherit").Bool(); inherit {
				names = model.NewList([]model.Value{ghaString("*")}, model.Loc{})
			}
			if names.IsUnknown() {
				unknown(job.File)
			}
			for _, i := range steps[jobKey{wf.File, ghaText(id)}] {
				if err := ctx.Err(); err != nil {
					return DetectOutput{}, err
				}
				step := nodes[i]
				s := step.Root()
				isAgent, ok := ghaField(s, "is_agent").Bool()
				if !ok {
					unknown(step.File)
					continue
				}
				if !isAgent {
					continue
				}
				// A job of a called workflow can have less than the calling job.
				perms := ghaField(s, "job_permissions_effective")
				write, known := ghaWrites(perms)
				if known && !write && names.Len() == 0 {
					continue
				}
				agent := ghaField(s, "agent")
				name := ghaText(ghaField(agent, "id"))
				if ghaText(ghaField(agent, "kind")) == "action" {
					name += "@" + ghaText(ghaField(ghaField(s, "uses"), "ref"))
				}
				index := ghaField(s, "index")
				n, _ := index.Int()
				h := DetectHit{Subject: i, Location: Location{Path: step.File, Line: index.Loc().Line, Pointer: "/jobs/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(ghaText(id)) + "/steps/" + strconv.FormatInt(n, 10)}, Evidence: map[string]model.Value{
					"workflow": ghaString(wf.File), "job": id, "trigger": ghaField(wf.Root(), "triggers"),
					"agent": ghaString(name), "permissions": perms, "secrets_referenced": names,
					"gate": ghaField(s, "access_gate"), "id_token_write": ghaIDTokenWrite(perms),
				}}
				if !known || ghaShellFallback(s, expression) {
					h.Confidence = "medium"
				}
				if perms.Kind() != model.KindMap {
					h.Evidence["permissions"] = ghaString("unknown (repository default)")
				}
				out.Hits = append(out.Hits, h)
			}
		}
	}
	slices.SortFunc(out.Hits, CompareHits)
	slices.SortFunc(out.Unassessed, func(a, b Unassessed) int { return strings.Compare(a.Path, b.Path) })
	out.Unassessed = slices.Compact(out.Unassessed)
	return out, nil
}

// ghaWriteScopes are the scopes whose write level counts as write access
// (scan-engine §4.10 definition 3); the model's has_write uses the same.
var ghaWriteScopes = []string{ //nolint:gochecknoglobals // immutable data list
	"contents", "pull-requests", "issues", "actions", "discussions", "packages", "deployments", "statuses", "checks",
	"id-token",
}

// ghaWrites reports whether the permissions give write access; known is false
// when they are not a map, or no scope is write and one is Unknown.
func ghaWrites(perms model.Value) (write, known bool) {
	known = perms.Kind() == model.KindMap
	for _, scope := range ghaWriteScopes {
		level, status := perms.Get(scope)
		if ghaText(level) == "write" {
			return true, true
		}
		known = known && status != model.StatusUnknown
	}
	return false, known
}

// ghaShellFallback reports whether the agent of step s was found in the words
// of a script that does not parse as shell, which caps the confidence at
// medium (scan-engine §4.7). The expression pattern is ghaRunExpression.
func ghaShellFallback(s model.Value, expression *regexp.Regexp) bool {
	if ghaText(ghaField(ghaField(s, "agent"), "kind")) != "cli" {
		return false
	}
	_, err := classify.Parse(expression.ReplaceAllString(ghaText(ghaField(s, "run")), "GHA_EXPR"))
	return err != nil
}

// ghaRunExpression matches an expression of a script, which the runner
// replaces before the shell reads it. It is compiled on first use, not at
// initialisation.
var ghaRunExpression = sync.OnceValues(func() (*regexp.Regexp, error) { //nolint:gochecknoglobals // immutable, compiled once
	return regexp.Compile(`\$\{\{[\s\S]*?\}\}`)
})

// ghaIDTokenWrite reports whether the permissions give id-token: write;
// Unknown when the permissions or the level of that scope are Unknown.
func ghaIDTokenWrite(perms model.Value) model.Value {
	level, status := perms.Get("id-token")
	if perms.Kind() != model.KindMap || status == model.StatusUnknown {
		return model.NewUnknown(reasonUnparsed, model.Loc{})
	}
	return model.NewBool(ghaText(level) == "write", model.Loc{})
}

func ghaField(v model.Value, key string) model.Value { x, _ := v.Get(key); return x }
func ghaText(v model.Value) string                   { s, _ := v.Str(); return s }
func ghaString(s string) model.Value                 { return model.NewString(s, "", model.Loc{}) }
