// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// ghaExposure joins the workflow model of scan-engine §4.10.
type ghaExposure struct{}

func (ghaExposure) Name() string    { return "gha_agent_exposure" }
func (ghaExposure) Version() int    { return 1 }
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
	unknown := func(path string) {
		out.Unassessed = append(out.Unassessed, Unassessed{Path: path, Reason: reasonUnparsed})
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
		for _, job := range in.Nodes.ByKind("job") {
			if job.File != wf.File {
				continue
			}
			j := job.Root()
			id := ghaField(j, "id")
			if ghaField(j, "agent_steps").IsUnknown() {
				unknown(job.File)
			}
			perms, names := ghaField(j, "permissions_effective"), ghaField(j, "reachable_secrets")
			if inherit, _ := ghaField(j, "secrets_inherit").Bool(); inherit {
				names = model.NewList([]model.Value{ghaString("*")}, model.Loc{})
			}
			write, known := ghaField(j, "has_write").Bool()
			if names.IsUnknown() {
				unknown(job.File)
			}
			if known && !write && !perms.IsUnknown() && names.Len() == 0 {
				continue
			}
			for i, step := range in.Nodes.Nodes() {
				if err := ctx.Err(); err != nil {
					return DetectOutput{}, err
				}
				s := step.Root()
				if step.Kind != "step" || step.File != wf.File || ghaText(ghaField(s, "job")) != ghaText(id) {
					continue
				}
				isAgent, ok := ghaField(s, "is_agent").Bool()
				if !ok {
					unknown(step.File)
					continue
				}
				if !isAgent {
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
				if perms.IsUnknown() || !known {
					h.Confidence = "medium"
				}
				if perms.IsUnknown() {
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

// ghaIDTokenWrite reports whether the permissions give id-token: write;
// Unknown when the permissions or the level of that scope are Unknown.
func ghaIDTokenWrite(perms model.Value) model.Value {
	level, status := perms.Get("id-token")
	if perms.IsUnknown() || status == model.StatusUnknown {
		return model.NewUnknown(reasonUnparsed, model.Loc{})
	}
	return model.NewBool(ghaText(level) == "write", model.Loc{})
}

func ghaField(v model.Value, key string) model.Value { x, _ := v.Get(key); return x }
func ghaText(v model.Value) string                   { s, _ := v.Str(); return s }
func ghaString(s string) model.Value                 { return model.NewString(s, "", model.Loc{}) }
