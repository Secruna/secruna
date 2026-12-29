// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cigitlab

import (
	"testing"
)

// inherit: selects what a job takes from default:, from the top-level
// keywords that act as defaults, and from the top-level variables.
func TestInherit(t *testing.T) {
	t.Parallel()
	out, _ := parseFixture(t, "inherit")
	nodes := renderNodes(out)
	diff(t, "diagnostics", len(out.Diagnostics), 0)
	const (
		image   = "image|alpine:3.20|exact_version|false|external"
		service = "service|postgres:16|exact_version|false|external"
	)
	for _, tc := range []struct {
		job     string
		refs    []string
		env     map[string]any
		secrets []any
		steps   []string
	}{
		{
			"everything",
			[]string{image, service},
			map[string]any{"REGION": "eu", "STAGE": "test"},
			[]any{"*", "VAULT_TOKEN"},
			[]string{
				entryFile + "|pre_get_sources_script|echo hook", entryFile + "|before_script|echo default",
				entryFile + "|script|echo everything", entryFile + "|after_script|echo after",
			},
		},
		{"nothing", []string{}, map[string]any{"OWN": "value"}, []any{"*"}, []string{entryFile + "|script|echo nothing"}},
		{"some", []string{image, service}, map[string]any{"REGION": "eu"}, []any{"*"}, []string{entryFile + "|script|echo some"}},
		{
			"extended",
			[]string{"image|debian:12|exact_version|false|external"},
			map[string]any{"STAGE": "test"},
			[]any{"*"},
			[]string{entryFile + "|script|echo extended"},
		},
	} {
		j := jobNode(t, nodes, tc.job)
		diff(t, tc.job+": references", refLines(j["external_references"]), tc.refs)
		diff(t, tc.job+": variables", env(j), any(tc.env))
		diff(t, tc.job+": secrets", j["reachable_secrets"], any(tc.secrets))
		diff(t, tc.job+": steps", stepLines(nodes, tc.job), tc.steps)
		diff(t, tc.job+": complete", j["model_complete"], true)
	}
}

// The forms of inherit:default. A form that is not resolved keeps every
// default and leaves the job incomplete; it never drops one silently.
func TestInheritForms(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		inherit    string
		image      string
		unresolved []any
	}{
		{"{default: true}", "alpine", []any{}},
		{"{default: }", "alpine", []any{}},
		{"{variables: false}", "alpine", []any{}},
		{"", "alpine", []any{}},
		{"{default: no}", "<null>", []any{}},
		{"{default: []}", "<null>", []any{}},
		{"{default: [before_script]}", "<null>", []any{}},
		{"!reference [.b, inherit]", "alpine", []any{".b"}},
		{"{default: !reference [.b, x]}", "alpine", []any{".b"}},
		{"{default: [!reference [.b, x]]}", "alpine", []any{".b"}},
		{"{default: \"$[[ inputs.keep ]]\"}", "alpine", []any{"$[[ inputs.keep ]]"}},
		{"{default: [\"$[[ inputs.key ]]\"]}", "alpine", []any{"$[[ inputs.key ]]"}},
	} {
		j := jobNode(t, renderNodes(parseText("default:\n  image: alpine\na:\n  inherit: "+tc.inherit+"\n  script: [echo]\n")), "a")
		diff(t, tc.inherit, []any{text(j["image"]), j["extends_unresolved"], j["model_complete"]},
			[]any{tc.image, tc.unresolved, len(tc.unresolved) == 0})
	}

	// A default that is not resolved concerns only the jobs that take it.
	nodes := renderNodes(parseText("default:\n  services: !reference [.b, services]\na:\n  script: [echo]\nb:\n  inherit: {default: false}\n  script: [echo]\n"))
	diff(t, "takes the reference", jobNode(t, nodes, "a")["extends_unresolved"], any([]any{".b"}))
	diff(t, "does not take it", jobNode(t, nodes, "b")["model_complete"], true)

	j := jobNode(t, renderNodes(parseText("default: !reference [.b, default]\na:\n  script: [echo]\n")), "a")
	diff(t, "whole default: by reference", []any{j["extends_unresolved"], j["model_complete"]}, []any{[]any{".b"}, false})
}

// An input stands where the parser needs a list or a mapping: what it holds
// is not in the file, so the job names the expression as unresolved.
func TestInputsForWholeKeys(t *testing.T) {
	t.Parallel()
	const input = "$[[ inputs.value ]]"
	header := "spec:\n  inputs:\n    value:\n      type: array\n---\n"
	for _, tc := range []struct{ name, data string }{
		{"services", "a:\n  services: " + input + "\n  script: [echo]\n"},
		{"default services", "default:\n  services: " + input + "\na:\n  script: [echo]\n"},
		{"matrix", "a:\n  parallel:\n    matrix: " + input + "\n  script: [echo]\n"},
		{"variables", "variables: " + input + "\na:\n  script: [echo]\n"},
		{"extends", "a:\n  extends: " + input + "\n  script: [echo]\n"},
	} {
		j := jobNode(t, renderNodes(parseText(header+tc.data)), "a")
		diff(t, tc.name, []any{j["extends_unresolved"], j["model_complete"]}, []any{[]any{input}, false})
	}
	j := jobNode(t, renderNodes(parseText(header+"a:\n  services: "+input+"\n  script: [echo]\n")), "a")
	diff(t, "services: reference", refLines(j["external_references"]), []string{"service|" + input + "|<unknown>|false|external"})

	// An input inside a scalar is part of its text and hides no key.
	j = jobNode(t, renderNodes(parseText(header+"a:\n  image: app:"+input+"\n  parallel: "+input+"\n  script: [echo]\n")), "a")
	diff(t, "image: reference", refLines(j["external_references"]), []string{"image|app:" + input + "|<unknown>|false|external"})
	diff(t, "scalars: complete", j["model_complete"], true)
}

// The rules of an include are not evaluated: its file is modelled, its
// reference is conditional and the pipeline is not complete.
func TestIncludeRules(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		entryFile: `include:
  - local: ci/a.yml
    rules:
      - if: $CI_COMMIT_BRANCH == "main"
  - local: ci/b.yml
  - template: Jobs/SAST.gitlab-ci.yml
    rules:
      - exists: [go.mod]
`,
		"ci/a.yml": "a:\n  script: [echo a]\n",
		"ci/b.yml": "b:\n  script: [echo b]\n",
	}
	nodes := renderNodes(parseFiles(files))
	p := pipelineNode(t, nodes)
	conditional := []any{}
	includes, _ := p["includes"].([]any)
	for _, it := range includes {
		m, _ := it.(map[string]any)
		conditional = append(conditional, m["conditional"])
	}
	diff(t, "conditional", conditional, []any{true, nil, true})
	diff(t, "jobs", jobIDs(nodes), []string{"a", "b"})

	files[entryFile] = "include:\n  - local: ci/a.yml\n    rules: [{if: $CI_COMMIT_TAG}]\n"
	nodes = renderNodes(parseFiles(files))
	p = pipelineNode(t, nodes)
	diff(t, "includes", refLines(p["includes"]), []string{"local|ci/a.yml|commit|true|"})
	diff(t, "complete", []any{p["model_complete"], jobNode(t, nodes, "a")["model_complete"]}, []any{false, false})

	files[entryFile] = "include:\n  - local: ci/a.yml\n    rules:\n"
	diff(t, "no rules: complete", pipelineNode(t, renderNodes(parseFiles(files)))["model_complete"], true)
}
