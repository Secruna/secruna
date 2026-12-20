// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/parse/ciazure"
)

// TestAzureRuleModelInputs requires distinct detector inputs for source facts
// that change SCN-635 evidence or SCN-636 install findings. The detector contract
// permits only model nodes, so discarded facts cannot be recovered by a rule.
func TestAzureRuleModelInputs(t *testing.T) {
	for _, tc := range []struct {
		name, source, before, after string
	}{
		{
			name: "npm install version",
			source: "steps:\n- task: Npm@1\n  inputs:\n    command: custom\n" +
				"    customCommand: install -g @anthropic-ai/claude-code\n- script: claude -p audit\n",
			before: "@anthropic-ai/claude-code", after: "@anthropic-ai/claude-code@1.2.3",
		},
		{
			name: "checkout token exposure",
			source: "steps:\n- checkout: self\n  persistCredentials: false\n" +
				"- script: claude -p audit --dangerously-skip-permissions\n",
			before: "persistCredentials: false", after: "persistCredentials: true",
		},
		{
			name:   "pull request trigger evidence",
			source: "pr: [main]\nsteps:\n- script: claude -p audit --dangerously-skip-permissions\n",
			before: "pr: [main]", after: "pr: [test]",
		},
		{
			name: "webhook identity evidence",
			source: "resources:\n  webhooks:\n  - webhook: first\n    connection: acme\n" +
				"steps:\n- script: claude -p audit --dangerously-skip-permissions\n",
			before: "webhook: first", after: "webhook: other",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			produce := func(source string) parse.Produced {
				return ciazure.Model(t.Context(), parse.UnitInput{ID: "unit", Kind: "repository"},
					parse.FileInput{
						Path: "azure-pipelines.yml", Client: ciazure.Platform,
						Scope: model.ScopeProject, Format: "yaml", Data: []byte(source),
					}, nil)
			}
			changed := strings.Replace(tc.source, tc.before, tc.after, 1)
			if changed == tc.source {
				t.Fatal("fixture did not change")
			}
			before, after := produce(tc.source), produce(changed)
			if len(before.Nodes) == 0 || len(after.Nodes) == 0 {
				t.Fatal("fixture produced no nodes")
			}
			if len(before.Diagnostics)+len(after.Diagnostics)+len(before.Unparsed)+len(after.Unparsed) != 0 {
				t.Fatal("fixture was not fully parsed")
			}
			if cmp.Equal(before.Nodes, after.Nodes, cmp.Comparer(func(a, b model.Value) bool {
				return reflect.DeepEqual(a, b)
			})) {
				t.Fatal("different catalogue facts produce identical detector inputs")
			}
		})
	}
}
