// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
)

// TestSCN609Fingerprints checks that a baseline entry for one finding never
// covers another finding of the same workflow: two agent steps of one job, or
// the variable of two jobs. The entry of a job variable still matches when
// another job sets the variable too.
func TestSCN609Fingerprints(t *testing.T) {
	p := ghaPlan(t, "SCN-609")
	const (
		agent = "      - uses: anthropics/claude-code-action@v1\n"
		full  = agent + "        with: {show_full_output: true}\n"
		debug = "    env: {ACTIONS_STEP_DEBUG: true}\n    steps:\n" + agent
	)
	fingerprints := func(t *testing.T, jobs string, want int) map[string]bool {
		t.Helper()
		env := rules.Env{Config: scanConfig(caseConfig{})}
		got, _, err := evaluate(t.Context(), []*rules.Plan{p}, []caseUnit{{unit: ghaUnit(t, "jobs:\n"+jobs, ""), env: env}})
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, f := range got {
			seen[f.Fingerprint] = true
		}
		if len(got) != want || len(seen) != want {
			t.Fatalf("%d findings with %d fingerprints, want %d of each", len(got), len(seen), want)
		}
		return seen
	}

	t.Run("steps with current discriminator", func(t *testing.T) {
		fingerprints(t, "  review:\n    steps:\n"+full+full, 2)
	})
	t.Run("steps with original discriminator", func(t *testing.T) {
		original := "{{job}}|{{input}}"
		current := p.Rule.Report.Fingerprint.Discriminator
		p.Rule.Report.Fingerprint.Discriminator = &original
		defer func() { p.Rule.Report.Fingerprint.Discriminator = current }()
		fingerprints(t, "  review:\n    steps:\n"+full+full, 2)
	})

	first := fingerprints(t, "  first:\n"+debug, 1)
	second := fingerprints(t, "  second:\n"+debug, 1)
	both := fingerprints(t, "  first:\n"+debug+"  second:\n"+debug, 2)
	for fp := range first {
		if second[fp] {
			t.Error("the variables of two jobs have the same fingerprint")
		}
		if !both[fp] {
			t.Error("the fingerprint of the first job's variable depends on the second job")
		}
	}
	for fp := range second {
		if !both[fp] {
			t.Error("the fingerprint of the second job's variable depends on the first job")
		}
	}
}
