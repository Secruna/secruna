// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"encoding/hex"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// ciService is the reference kind of a service container image.
const ciService = "service"

// addCIWorkflow preserves the legacy records for SCN-60x and adds neutral
// projections. No external reference is fetched. Unknown legacy inputs remain
// Unknown; remote reusable workflows additionally have unknown agent steps.
// bodies holds, by job id, the local YAML that each analysed job runs besides
// its own: the called reusable workflow and the steps of composite actions.
func addCIWorkflow(out Produced, root *YAMLValue, bodies map[string][]*YAMLValue) Produced {
	ciKind := func(kind string) string {
		switch kind {
		case KindWorkflow:
			return model.KindCIPipeline
		case KindJob:
			return model.KindCIJob
		case KindStep:
			return model.KindCIStep
		}
		return ""
	}
	for i := range out.Unparsed {
		for _, kind := range slices.Clone(out.Unparsed[i].Kinds) {
			if kind = ciKind(kind); kind != "" {
				out.Unparsed[i].Kinds = append(out.Unparsed[i].Kinds, kind)
			}
		}
	}
	if root == nil || root.Kind != YAMLMap {
		return out
	}
	on, triggers, _ := normaliseOn(yamlMember(root, "on"))
	if on.IsUnknown() || len(triggers.Items()) == 0 {
		triggers = model.NewUnknown(reasonTriggers, triggers.Loc())
	}
	if triggers.Kind() == model.KindList {
		var items []model.Value
		for _, event := range triggers.Items() {
			name, _ := event.Str()
			trust := ""
			switch triggerClass(name) {
			case classTrusted:
				trust = model.CITrusted
			case classPrivUntrusted:
				trust = model.CIUntrustedContributor
			case classPR:
				trust = model.CIFork
			}
			items = append(items, model.CITrigger(name, trust, event.Loc()))
		}
		triggers = model.NewList(items, triggers.Loc())
	}
	for _, n := range slices.Clone(out.Nodes) {
		kind := ciKind(n.Kind)
		if kind == "" {
			continue
		}
		loc := model.Loc{Line: root.Pos.Line, Col: root.Pos.Column}
		fields := []model.Member{{Key: "platform", Value: str("github-actions")}, {Key: "triggers", Value: triggers}}
		switch n.Kind {
		case KindJob:
			id, _ := nodeField(n, "id").Str()
			job := yamlMember(yamlMember(root, "jobs"), id)
			loc = model.Loc{Line: job.Pos.Line, Col: job.Pos.Column}
			env := ciEnv(envMap(yamlMember(root, "env")), envMap(yamlMember(job, "env")))
			refs := &YAMLValue{Kind: YAMLSeq, Elems: append([]*YAMLValue{yamlMember(root, "env"), job}, bodies[id]...)}
			secrets, vars := ciContextRefs(refs, "secrets"), ciContextRefs(refs, "vars")
			if unreadLocalCall(yamlMember(job, "uses"), bodies[id]) {
				secrets, vars = model.NewUnknown(reasonLocalUnread, loc), model.NewUnknown(reasonLocalUnread, loc)
			}
			if inherit, _ := nodeField(n, "secrets_inherit").Bool(); inherit {
				secrets = strList([]string{"*"})
			}
			imageValue := ciContainerImage(yamlMember(job, "container"))
			external := ciReferences(optional(yamlMember(job, "uses")), "template")
			agents := nodeField(n, "agent_steps")
			if agents.Kind() == model.KindNull {
				agents = model.NewUnknown(reasonUnparsed, loc)
			}
			if len(external.Items()) > 0 {
				agents = model.NewUnknown("ci_external_unresolved", loc)
			}
			external = model.NewList(slices.Concat(external.Items(), ciReferences(imageValue, "image").Items(),
				ciServiceReferences(yamlMember(job, "services"))), loc)
			fields = append(fields,
				model.Member{Key: "reachable_secrets", Value: secrets},
				model.Member{Key: "reachable_variables", Value: model.NewMap([]model.Member{{Key: "env", Value: env}, {Key: "vars", Value: vars}}, loc)},
				model.Member{Key: "token_scope", Value: nodeField(n, "permissions_effective")},
				model.Member{Key: "image", Value: imageValue},
				model.Member{Key: "external_references", Value: external},
				model.Member{Key: "agent_steps", Value: agents})
		case KindStep:
			loc = nodeField(n, "index").Loc()
			fields = append(fields, model.Member{Key: "external_references", Value: ciStepReferences(nodeField(n, "uses"))},
				model.Member{Key: "token_scope", Value: nodeField(n, "job_permissions_effective")})
		}
		out.Nodes = append(out.Nodes, model.CINode(n, kind, loc, fields...))
	}
	return out
}

// unreadLocalCall reports whether a job calls a workflow whose body should be
// local but was not read: the names it references are then not known. A remote
// workflow is an unresolved external reference instead.
func unreadLocalCall(uses *YAMLValue, bodies []*YAMLValue) bool {
	return uses != nil && len(bodies) == 0 && (uses.Kind != YAMLString || strings.HasPrefix(uses.Text, "./"))
}

// ciContainerImage returns the image of a job or service container: null
// without a container, Unknown when the container names no readable image.
func ciContainerImage(container *YAMLValue) model.Value {
	if container == nil || container.Kind == YAMLNull {
		return optional(container)
	}
	image := container
	if container.Kind == YAMLMap {
		image = yamlMember(container, "image")
	}
	if image == nil || image.Kind != YAMLString {
		return model.NewUnknown(reasonUnparsed, model.Loc{Line: container.Pos.Line, Col: container.Pos.Column})
	}
	return optional(image)
}

// ciServiceReferences returns one image reference per service container, and
// one with an Unknown target for services that are not a mapping.
func ciServiceReferences(services *YAMLValue) []model.Value {
	if services == nil || services.Kind == YAMLNull {
		return nil
	}
	if services.Kind != YAMLMap {
		unknown := model.NewUnknown(reasonUnparsed, model.Loc{Line: services.Pos.Line, Col: services.Pos.Column})
		return ciReferences(unknown, ciService).Items()
	}
	var out []model.Value
	for _, m := range services.Members {
		out = append(out, ciReferences(ciContainerImage(m.Value), ciService).Items()...)
	}
	return out
}

func ciEnv(parent, child model.Value) model.Value {
	if parent.IsUnknown() {
		return parent
	}
	if child.IsUnknown() {
		return child
	}
	return model.NewMap(append(parent.Members(), child.Members()...), child.Loc())
}

// ciContextRefs records all statically referenced secrets/vars, including model
// credentials (unlike the legacy exposure-rule field). A dynamic name is *.
func ciContextRefs(v *YAMLValue, context string) model.Value {
	var names []string
	known := true
	var walk func(*YAMLValue, bool)
	walk = func(x *YAMLValue, bare bool) {
		if x == nil {
			return
		}
		for _, m := range x.Members {
			walk(m.Value, m.Name == "if")
		}
		for _, e := range x.Elems {
			walk(e, false)
		}
		if x.Kind != YAMLString {
			return
		}
		for _, expr := range GHAExpressions(x.Text, bare) {
			known = known && !expr.Unparsed
			for _, ref := range expr.Contexts {
				prefix, name, _ := strings.Cut(ref.Path, ".")
				if prefix != context {
					continue
				}
				if name == "" || strings.Contains(name, "*") {
					name = "*"
				} else if context == "secrets" {
					name = ref.Name
				} else {
					name = strings.ToUpper(name)
				}
				if name == "" {
					name = "*"
				}
				names = append(names, name)
			}
		}
	}
	walk(v, false)
	if !known {
		return model.NewUnknown(reasonUnparsed, model.Loc{})
	}
	slices.Sort(names)
	return strList(slices.Compact(names))
}

func ciReferences(target model.Value, kind string) model.Value {
	if target.Kind() == model.KindNull {
		return model.NewList(nil, target.Loc())
	}
	text, ok := target.Str()
	if ok && strings.HasPrefix(text, "./") {
		return model.NewList(nil, target.Loc())
	}
	pin := ""
	if _, secret := target.Secret(); ok && !secret && !strings.Contains(text, "${{") {
		_, ref, hasRef := strings.Cut(text, "@")
		pin = model.CIPinNone
		if !hasRef && (kind == "image" || kind == ciService || strings.HasPrefix(text, "docker://")) {
			if colon := strings.LastIndex(text, ":"); colon > strings.LastIndex(text, "/") {
				ref, hasRef = text[colon+1:], true
			}
		}
		if hasRef {
			switch refKind(ref) {
			case "sha":
				pin = model.CIPinCommit
			case "tag":
				pin = model.CIPinExactVersion
			case "unknown":
				pin = ""
			}
		}
		if digest, found := strings.CutPrefix(ref, "sha256:"); found {
			if _, err := hex.DecodeString(digest); err == nil && len(digest) == 64 {
				pin = model.CIPinDigest
			}
		}
	}
	return model.NewList([]model.Value{model.CIReference(kind, target, pin)}, target.Loc())
}

func ciStepReferences(uses model.Value) model.Value {
	if uses.Kind() != model.KindMap {
		return ciReferences(uses, "action")
	}
	get := func(key string) string { v, _ := uses.Get(key); s, _ := v.Str(); return s }
	if get("ref_kind") == "local" {
		return model.NewList(nil, uses.Loc())
	}
	// A part that holds a secret is the target: text rebuilt around its
	// redacted form would be read as another secret.
	for _, part := range uses.Members() {
		if _, secret := part.Value.Secret(); secret {
			return ciReferences(part.Value, "action")
		}
	}
	target := "docker://" + get("path")
	if get("ref_kind") != "docker" {
		target = get("owner") + "/" + get("repo")
		if path := get("path"); path != "" {
			target += "/" + path
		}
		if ref := get("ref"); ref != "" {
			target += "@" + ref
		}
	}
	return ciReferences(model.NewString(target, "", uses.Loc()), "action")
}
