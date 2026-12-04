// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
)

func TestCopilotUnknownInputs(t *testing.T) {
	t.Parallel()
	const workflow = ".github/workflows/copilot-setup-steps.yml"
	const agent = ".github/agents/acme.agent.md"
	const setup = "permissions: {}\njobs:\n  setup:\n    steps:\n      - run: |\n          "
	for _, tt := range []struct{ name, id, path, data string }{
		{"malformed-workflow", "SCN-403", workflow, "jobs: [\n"},
		{"malformed-shell", "SCN-403", workflow, setup + `echo "${{ secrets.X }}` + "\n"},
		{"malformed-expression", "SCN-403", workflow, setup + `echo "${{ secrets. }}"` + "\n"},
		{"unknown-command", "SCN-403", workflow, setup + `${{ inputs.command }}` + "\n"},
		{"malformed-front-matter", "SCN-404", agent, "---\ntools: [\n---\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("../../../../rules", tt.id+".yaml"))
			if err != nil {
				t.Fatal(err)
			}
			plan, err := rules.Compile(data)
			if err != nil {
				t.Fatal(err)
			}
			work := t.TempDir()
			if err := writeGit(t.TempDir(), filepath.Join(work, unitDir)); err != nil {
				t.Fatal(err)
			}
			if err := writeFile(filepath.Join(work, unitDir, tt.path), []byte(tt.data)); err != nil {
				t.Fatal(err)
			}
			units, err := scanUnits(t.Context(), work, caseConfig{})
			if err != nil {
				t.Fatal(err)
			}
			findings, na, err := evaluate(t.Context(), []*rules.Plan{plan}, units)
			if err != nil {
				t.Fatal(err)
			}
			if len(findings) != 0 || len(na) == 0 {
				t.Fatalf("findings = %d, not assessed = %v", len(findings), na)
			}
			for _, reason := range na {
				if !strings.Contains(reason, tt.path+": input_unparsed") {
					t.Fatalf("unexpected not-assessed record: %s", reason)
				}
			}
		})
	}
}
