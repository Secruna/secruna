// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cigitlab

import (
	"context"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
)

// A trigger: job records the project or the configuration it starts. The
// jobs of a child pipeline are part of this pipeline and are not modelled, so
// neither the job nor the pipeline is complete; nothing is opened.
func TestTriggerJobs(t *testing.T) {
	t.Parallel()
	out, opened := parseFixture(t, "downstream")
	nodes := renderNodes(out)
	diff(t, "opened", opened, []string(nil))
	diff(t, "diagnostics", len(out.Diagnostics), 0)
	for _, tc := range []struct {
		job      string
		refs     []string
		complete bool
	}{
		{"unit", []string{}, true},
		{"short-form", []string{"downstream|acme/downstream|none|false|external"}, true},
		{"long-form", []string{"downstream|acme/deployments|none|false|external"}, true},
		{"child-short", []string{"local|ci/child.yml|commit|false|child_pipeline"}, false},
		{"child-list", []string{
			"local|/ci/child.yml|commit|false|child_pipeline",
			"project|/child.yml|commit|false|external",
			"template|Jobs/SAST.gitlab-ci.yml|none|false|external",
			"artifact|generated.yml|none|false|generated",
		}, false},
		{"child-inherited", []string{"remote|https://ci.example.com/child.yml|none|false|external"}, false},
	} {
		j := jobNode(t, nodes, tc.job)
		diff(t, tc.job+": references", refLines(j["external_references"]), tc.refs)
		diff(t, tc.job+": complete", j["model_complete"], tc.complete)
	}
	refs, _ := jobNode(t, nodes, "long-form")["external_references"].([]any)
	if len(refs) != 1 {
		t.Fatalf("long-form: %d references, want 1", len(refs))
	}
	ref, _ := refs[0].(map[string]any)
	diff(t, "branch of the downstream project", ref["ref"], "stable")
	p := pipelineNode(t, nodes)
	diff(t, "pipeline complete", p["model_complete"], false)
	diff(t, "a child pipeline is no include of this one", refLines(p["includes"]), []string{})

	// A downstream project has its own configuration: this pipeline is whole.
	p = pipelineNode(t, renderNodes(parseText("a:\n  trigger: acme/downstream\n")))
	diff(t, "downstream project: pipeline complete", p["model_complete"], true)
}

// A trigger: of no known form is recorded and is never a complete model.
func TestTriggerOfUnknownForm(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, trigger, want string }{
		{"list", "[acme/a]", "downstream|<unknown>|<unknown>|false|invalid"},
		{"no target", "{strategy: depend}", "downstream|<unknown>|<unknown>|false|invalid"},
		{"reference", "!reference [.a, trigger]", "downstream|<unknown>|<unknown>|false|invalid"},
		{"include entry", "{include: [{unknown: x}]}", "downstream|<unknown>|<unknown>|false|invalid"},
		{"empty include", "{include: }", "downstream|<unknown>|<unknown>|false|invalid"},
	} {
		nodes := renderNodes(parseText("a:\n  trigger: " + tc.trigger + "\n"))
		j := jobNode(t, nodes, "a")
		diff(t, tc.name, refLines(j["external_references"]), []string{tc.want})
		diff(t, tc.name+": job complete", j["model_complete"], false)
		diff(t, tc.name+": pipeline complete", pipelineNode(t, nodes)["model_complete"], false)
	}
}

// A key that is taken from another job by !reference is not expanded: the
// job names that job as unresolved instead of looking as if the key were
// absent. A script line has its own Unknown step.
func TestReferenceKeys(t *testing.T) {
	t.Parallel()
	out, _ := parseFixture(t, "reference-keys")
	nodes := renderNodes(out)
	j := jobNode(t, nodes, "whole-keys")
	diff(t, "unresolved", []any{j["extends_unresolved"], j["model_complete"]}, []any{[]any{".shared"}, false})
	diff(t, "image", text(j["image"]), "<unknown>")
	diff(t, "references", refLines(j["external_references"]), []string{
		"image|<unknown>|<unknown>|false|external", "service|<unknown>|<unknown>|false|external",
	})
	j = jobNode(t, nodes, "one-service")
	diff(t, "one service", refLines(j["external_references"]), []string{
		"image|alpine:3.20|exact_version|false|external", "service|<unknown>|<unknown>|false|external",
	})
	j = jobNode(t, nodes, "script-only")
	diff(t, "script only", []any{j["extends_unresolved"], j["model_complete"]}, []any{[]any{}, true})
	diff(t, "script step", stepLines(nodes, "script-only"), []string{entryFile + "|script|<unknown>"})

	for _, tc := range []struct{ name, data string }{
		{"default", "default:\n  id_tokens: !reference [.b, id_tokens]\na:\n  script: [echo]\n"},
		{"top level", "variables: !reference [.b, variables]\na:\n  script: [echo]\n"},
		{"hooks", "a:\n  hooks: !reference [.b, hooks]\n  script: [echo]\n"},
		{"default hooks", "default:\n  hooks: !reference [.b, hooks]\na:\n  script: [echo]\n"},
		{"parallel", "a:\n  parallel: !reference [.b, parallel]\n  script: [echo]\n"},
		{"matrix", "a:\n  parallel:\n    matrix: !reference [.b, parallel, matrix]\n  script: [echo]\n"},
	} {
		j := jobNode(t, renderNodes(parseText(tc.data)), "a")
		diff(t, tc.name, []any{j["extends_unresolved"], j["model_complete"]}, []any{[]any{".b"}, false})
	}
}

// The pin class is read from the form of the reference alone.
func TestPinClasses(t *testing.T) {
	t.Parallel()
	const sha1 = "0123456789abcdef0123456789abcdef01234567"
	const sha256 = sha1 + "89abcdef0123456789abcdef"
	for _, tc := range []struct{ entry, want string }{
		{"{project: a/b, file: x.yml, ref: " + sha256 + "}", model.CIPinCommit},
		{"{project: a/b, file: x.yml, ref: " + sha1[1:] + "}", model.CIPinNone},
		{"{project: a/b, file: x.yml, ref: v1.2}", model.CIPinNone},
		{"{project: a/b, file: x.yml, ref: $REF}", "<unknown>"},
		{"{component: example.com/a/b/c@1}", model.CIPinRange},
		{"{component: example.com/a/b/c@main}", model.CIPinNone},
		{"{component: example.com/a/b/c}", model.CIPinNone},
		{"{remote: https://example.com/x.yml, integrity: md5-x}", model.CIPinNone},
	} {
		p := pipelineNode(t, renderNodes(parseText("include:\n  - "+tc.entry+"\n")))
		list, _ := p["includes"].([]any)
		m, _ := list[0].(map[string]any)
		diff(t, tc.entry, text(m["pin"]), tc.want)
	}
	for _, tc := range []struct{ image, want string }{
		{"registry.example.com:5000/app", model.CIPinNone},
		{"registry.example.com:5000/app:1", model.CIPinExactVersion},
		{"app:1@sha256:" + sha256, model.CIPinDigest},
		{"app:1@sha256:" + sha1, model.CIPinNone},
	} {
		j := jobNode(t, renderNodes(parseText("a:\n  image: "+tc.image+"\n  script: [echo]\n")), "a")
		list, _ := j["external_references"].([]any)
		m, _ := list[0].(map[string]any)
		diff(t, tc.image, text(m["pin"]), tc.want)
	}
}

// A name that means another file on Windows is never opened and says so; a
// path that leaves the unit is told apart from it.
func TestIncludePathForms(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ path, reason string }{
		{`..\outside.yml`, "unsupported_path"},
		{`ci\build.yml`, "unsupported_path"},
		{`C:\outside.yml`, "unsupported_path"},
		{"C:/outside.yml", "unsupported_path"},
		{`\\host.example.com\share\x.yml`, "unsupported_path"},
		{"ci/build.yml:stream", "unsupported_path"},
		{"ci/a:b.yml", "unsupported_path"},
		{`../a\b.yml`, "outside_unit"},
		{"../C:/x.yml", "outside_unit"},
		{"/", "outside_unit"},
	} {
		rec := &recorder{read: func(string, int64) ([]byte, error) { return []byte("{}\n"), nil }}
		out := Parse(context.Background(), Input{
			Unit: testUnit, Path: entryFile, ReadFile: rec.ReadFile,
			Data: []byte("include:\n  - local: '" + tc.path + "'\n"),
		})
		diff(t, tc.path+": opened", rec.opened, []string(nil))
		p := pipelineNode(t, renderNodes(out))
		diff(t, tc.path, refLines(p["includes"]), []string{"local|" + tc.path + "|<unknown>|false|" + tc.reason})
		diff(t, tc.path+": complete", p["model_complete"], false)
	}
}
