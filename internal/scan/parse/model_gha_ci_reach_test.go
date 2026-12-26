// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
)

// TestCILocalBodiesReachability: a job reaches the secrets and variables that
// the local reusable workflow it calls and local composite actions reference.
func TestCILocalBodiesReachability(t *testing.T) {
	files := map[string]string{
		".github/workflows/deploy.yml": `on: {workflow_call: {secrets: {token: {required: true}}}}
env: {REGION: '${{ vars.REGION }}'}
jobs:
  prepare:
    if: vars.ENABLED == 'yes'
    steps:
      - run: deploy '${{ secrets.token }}'
      - uses: ./actions/notify
  ship:
    uses: ./.github/workflows/ship.yml
    with: {channel: '${{ vars.CHANNEL }}'}
    secrets: {key: '${{ secrets.SHIP_KEY }}'}
`,
		"actions/notify/action.yml": `runs:
  using: composite
  steps:
    - run: notify '${{ secrets.NOTIFY_KEY }}' '${{ vars.NOTIFY_URL }}'
`,
		".github/workflows/calls-only.yml": `on: workflow_call
jobs:
  ship: {uses: ./.github/workflows/ship.yml, secrets: {key: '${{ secrets.SHIP_KEY }}'}}
`,
		".github/workflows/bad.yml": "on: workflow_call\njobs: 3\n",
	}
	for _, tc := range []struct{ name, job, secrets, vars string }{
		{"composite", "{steps: [{uses: ./actions/notify}]}", `["NOTIFY_KEY"]`, `["NOTIFY_URL"]`},
		{
			"reusable", "{uses: ./.github/workflows/deploy.yml, secrets: {token: '${{ secrets.DEPLOY_TOKEN }}'}}",
			`["DEPLOY_TOKEN","NOTIFY_KEY","SHIP_KEY"]`, `["CHANNEL","ENABLED","NOTIFY_URL","REGION"]`,
		},
		{"reusable without steps", "{uses: ./.github/workflows/calls-only.yml}", `["SHIP_KEY"]`, `[]`},
		{"inherit", "{uses: ./.github/workflows/deploy.yml, secrets: inherit}", `["*"]`, `["CHANNEL","ENABLED","NOTIFY_URL","REGION"]`},
		{"unread", "{uses: ./.github/workflows/absent.yml}", "unknown", "unknown"},
		{"unread inherit", "{uses: ./.github/workflows/absent.yml, secrets: inherit}", `["*"]`, "unknown"},
		{"outside the unit", "{uses: ./../absent.yml}", "unknown", "unknown"},
		{"no jobs", "{uses: ./.github/workflows/bad.yml}", "unknown", "unknown"},
		{"malformed uses", "{uses: [acme]}", "unknown", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := stepNodes(t, workflowPath, "on: push\njobs:\n  other: {steps: []}\n  test: "+tc.job+"\n", files)
			jobs := nodesOf(p, model.KindCIJob)
			ciWant(t, jobs[1], "/reachable_secrets", tc.secrets)
			ciWant(t, jobs[1], "/reachable_variables/vars", tc.vars)
			// A called body is reachable from its caller only.
			ciWant(t, jobs[0], "/reachable_secrets", `[]`)
			ciWant(t, jobs[0], "/reachable_variables/vars", `[]`)
		})
	}
	// Without the step analysis no local body is read.
	u := UnitInput{ID: "local/acme"}
	f := FileInput{Path: workflowPath, Data: []byte("on: push\njobs: {test: {uses: ./.github/workflows/deploy.yml}}\n")}
	job := nodesOf(ModelWorkflow(t.Context(), u, f, GHAConfig{}), model.KindCIJob)[0]
	ciWant(t, job, "/reachable_secrets", "unknown")
	ciWant(t, job, "/reachable_variables/vars", "unknown")
}

// TestCIContextIndexes: a computed index or a whole context reaches every
// name; an expression that does not lex leaves the names Unknown.
func TestCIContextIndexes(t *testing.T) {
	for _, tc := range []struct{ expr, secrets, vars string }{
		{"vars[matrix.name]", `[]`, `["*"]`},
		{"vars[format('{0}_URL', vars.STAGE)]", `[]`, `["*","STAGE"]`},
		{"vars['mode']", `[]`, `["MODE"]`},
		{"toJSON(vars)", `[]`, `["*"]`},
		{"vars.*", `[]`, `["*"]`},
		{"secrets[matrix.name]", `["*"]`, `[]`},
		{"secrets[vars.NAME]", `["*"]`, `["NAME"]`},
		{"toJSON(secrets)", `["*"]`, `[]`},
		{"vars[", `[]`, `["*"]`},
		{"vars.A ; secrets.B", "unknown", "unknown"},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			p := stepNodes(t, workflowPath, "on: push\njobs:\n  test:\n    steps:\n      - run: |\n          echo ${{ "+tc.expr+" }}\n", nil)
			job := nodesOf(p, model.KindCIJob)[0]
			ciWant(t, job, "/reachable_secrets", tc.secrets)
			ciWant(t, job, "/reachable_variables/vars", tc.vars)
		})
	}
}

// TestCIContainerImages: the job container and the service containers are
// unresolved references; a container whose image cannot be read is Unknown
// and never "no container".
func TestCIContainerImages(t *testing.T) {
	const digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	type ref struct{ kind, target, pin string }
	unread := func(kind string) []ref { return []ref{{kind, "unknown", "unknown"}} }
	for _, tc := range []struct {
		job, image string
		refs       []ref
	}{
		{"{}", "null", nil},
		{"{container: null, services: null}", "null", nil},
		{"{container: 'acme/image:v1'}", `"acme/image:v1"`, []ref{{`"image"`, `"acme/image:v1"`, `"exact_version"`}}},
		{"{container: {}}", "unknown", unread(`"image"`)},
		{"{container: {options: --cpus 1}}", "unknown", unread(`"image"`)},
		{"{container: {image: null}}", "unknown", unread(`"image"`)},
		{"{container: {image: {name: acme}}}", "unknown", unread(`"image"`)},
		{"{container: [acme/image]}", "unknown", unread(`"image"`)},
		{"{container: 3}", "unknown", unread(`"image"`)},
		{
			"{container: '${{ matrix.image }}'}", `"${{ matrix.image }}"`,
			[]ref{{`"image"`, `"${{ matrix.image }}"`, "unknown"}},
		},
		{
			"{services: {db: {image: 'postgres:16.2'}, cache: {image: 'acme/cache@" + digest + "'}, bad: {ports: [1]}, worse: 3}}", "null",
			[]ref{
				{`"service"`, `"postgres:16.2"`, `"exact_version"`},
				{`"service"`, `"acme/cache@` + digest + `"`, `"digest"`},
				{`"service"`, "unknown", "unknown"},
				{`"service"`, "unknown", "unknown"},
			},
		},
		{"{services: '${{ fromJSON(inputs.services) }}'}", "null", unread(`"service"`)},
		{"{services: [postgres]}", "null", unread(`"service"`)},
	} {
		t.Run(tc.job, func(t *testing.T) {
			job := nodesOf(stepNodes(t, workflowPath, "on: push\njobs:\n  test: "+tc.job+"\n", nil), model.KindCIJob)[0]
			ciWant(t, job, "/image", tc.image)
			var got []ref
			for _, r := range nodeField(job, "external_references").Items() {
				get := func(key string) string { v, _ := r.Get(key); return show(v) }
				got = append(got, ref{get("kind"), get("target"), get("pin")})
			}
			if !slices.Equal(got, tc.refs) {
				t.Errorf("references = %v, want %v", got, tc.refs)
			}
		})
	}
}

// TestCISecretTargets: a secret in an external target is redacted in every
// node, and its reference has no known pin.
func TestCISecretTargets(t *testing.T) {
	const template = "{{secret:github_token:1}}"
	secret := string(expandSecretTemplates(t, []byte(template)))
	for _, tc := range []struct{ kind, job string }{
		{model.KindCIStep, "{steps: [{uses: 'acme/action@" + template + "'}]}"},
		{model.KindCIStep, "{steps: [{uses: 'docker://acme/image:" + template + "'}]}"},
		{model.KindCIJob, "{uses: 'acme/repo/.github/workflows/ci.yml@" + template + "'}"},
		{model.KindCIJob, "{container: 'acme/image:" + template + "'}"},
		{model.KindCIJob, "{services: {db: {image: 'acme/image:" + template + "'}}}"},
	} {
		t.Run(tc.job, func(t *testing.T) {
			wf := expandSecretTemplates(t, []byte("on: push\njobs:\n  test: "+tc.job+"\n"))
			p := stepNodes(t, workflowPath, string(wf), nil)
			n := nodesOf(p, tc.kind)[0]
			refs := nodeField(n, "external_references").Items()
			if len(refs) != 1 {
				t.Fatalf("references = %d, want 1", len(refs))
			}
			target, _ := refs[0].Get("target")
			if !strings.Contains(show(target), "<secret:github_token>") {
				t.Errorf("target = %s, want the redacted secret", show(target))
			}
			ciWant(t, n, "/external_references/0/pin", "unknown")
			for _, n := range p.Nodes {
				if strings.Contains(fmt.Sprint(model.NewMap(n.Fields, model.Loc{})), secret) {
					t.Errorf("%s node shows the secret", n.Kind)
				}
			}
		})
	}
}
