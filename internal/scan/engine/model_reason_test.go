// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/rules"
)

// workflowRule is a declarative rule, as a custom rule file has it, over one
// field of a workflow or job node.
const workflowRule = `schema: secruna.rule/v1
id: SCN-603
version: 1
title: Field of a workflow
target: gha
priority: must
release: scan-0.1
asi: [ASI02]
confidence: high
severity: { default: medium }
description: { checks: "One field of a workflow or job.", rationale: "The value is not known statically.", false_positives: "None in this test fixture." }
remediation: "Nothing to change in this test."
references:
  - { title: "Example reference", url: "https://example.com/", kind: vendor }
match:
  subject: { kind: KIND }
  where: { path: FIELD, equals: true }
report:
  message: "The field is true."
  location: value
  evidence:
    note: { from: "literal:n" }
tests:
  - { case: tp-1-true, kind: true_positive, description: "Field value" }
  - { case: tn-1-false, kind: true_negative, description: "Field value" }
`

// TestModelReasonsAreNotDetectorErrors: workflow triggers that cannot be
// parsed, a local action nested in a composite and a runner label without a
// static answer are not assessed for the real cause, never as a crashed
// detector. Missing input keeps an error-class diagnostic, so that --strict
// still fails; a custom runner label is valid and has none.
func TestModelReasonsAreNotDetectorErrors(t *testing.T) {
	const outer = "runs:\n  using: composite\n  steps:\n    - uses: ./inner\n"
	const inner = "runs:\n  using: composite\n  steps:\n    - run: echo inner\n      shell: bash\n"
	custom := func(kind, field string) []*rules.Rule {
		r, err := rules.Parse([]byte(strings.NewReplacer("KIND", kind, "FIELD", field).Replace(workflowRule)))
		if err != nil {
			t.Fatal(err)
		}
		return []*rules.Rule{r}
	}
	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}
	builtin := slices.DeleteFunc(all, func(r *rules.Rule) bool {
		return !slices.Contains([]string{"SCN-603", "SCN-605", "SCN-606", "SCN-609"}, r.ID)
	})
	for _, tc := range []struct {
		detail           string
		rules            []*rules.Rule
		on, runner, step string
		reason, code     string
	}{
		{"triggers_unparsed", custom("workflow", "/is_reusable"), "5", "ubuntu-latest", "run: echo hello", "input_unparsed", "parse_error"},
		{"composite_depth", builtin, "push", "ubuntu-latest", "uses: ./outer", "rule_limit_exceeded", "model_limit_exceeded"},
		{"runner_unknown", custom("job", "/self_hosted"), "push", "acme-large", "run: echo hello", "rule_skipped", ""},
	} {
		t.Run(tc.detail, func(t *testing.T) {
			root := t.TempDir()
			for name, data := range map[string]string{
				".git/config": "", ".github/workflows/audit.yml": "on: " + tc.on + "\npermissions: {contents: read}\njobs:\n  scan:\n    runs-on: " + tc.runner + "\n    steps:\n      - " + tc.step + "\n", "outer/action.yml": outer, "inner/action.yml": inner,
			} {
				file := filepath.Join(root, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			res, err := engine.Scan(t.Context(), engine.Options{Paths: []string{root}, Rules: tc.rules, Scope: "repo"})
			if err != nil {
				t.Fatal(err)
			}
			var recorded, diagnosed []string
			for _, na := range res.NotAssessed {
				if na.Detail != tc.detail || na.Reason != tc.reason {
					t.Errorf("not assessed %+v, want only %s with detail %s", na, tc.reason, tc.detail)
				}
				recorded = append(recorded, na.RuleID)
			}
			for _, d := range res.Diagnostics {
				if d.Code != tc.code || d.Class != "error" || d.Path != ".github/workflows/audit.yml" {
					t.Errorf("diagnostic %+v, want only the error %q of the workflow", d, tc.code)
				}
				diagnosed = append(diagnosed, d.RuleID)
			}
			if len(recorded) != len(tc.rules) || (tc.code != "" && !slices.Equal(recorded, diagnosed)) {
				t.Errorf("not assessed: %v, diagnosed: %v; want each of the %d rules once", recorded, diagnosed, len(tc.rules))
			}
		})
	}
}
