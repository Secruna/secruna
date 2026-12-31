// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/sarif"
	"github.com/secruna/secruna/pkg/schema"
)

// TestSARIFRuleMetadata: the descriptor of a built-in rule comes from its rule
// file, not from the first finding, so its default severity does not change
// with what a run finds (scan-engine §6.1).
func TestSARIFRuleMetadata(t *testing.T) {
	t.Parallel()

	builtin, err := builtinRules()
	if err != nil {
		t.Fatal(err)
	}

	i := slices.IndexFunc(builtin, func(r *rules.Rule) bool { return r.ID == "SCN-101" })
	if i < 0 {
		t.Fatal("no built-in rule SCN-101")
	}

	want := builtin[i]
	if want.Severity.Default != "high" || len(want.References) == 0 {
		t.Fatalf("SCN-101 has default severity %q and %d references; the test needs high and one", want.Severity.Default, len(want.References))
	}

	res := &schema.Result{
		Schema: "secruna.scan/v1",
		Tool:   json.RawMessage(`{"version":"0.1.0","rules_version":"2026.11"}`),
		Run:    json.RawMessage(`{"complete":true,"exit_code":0}`),
		Units:  json.RawMessage(`[{"id":"local/app"}]`),
		Findings: []schema.Finding{{
			RuleID: "SCN-101", Severity: "low", Confidence: "low", Title: "Title of the finding", Target: "other",
			Unit: "local/app", Scope: "project", Location: schema.Location{Path: ".claude/settings.json", StartLine: 3},
			Remediation: "Remediation of the finding.", Fingerprint: "sha256:" + strings.Repeat("ab", 32),
		}},
	}

	var stderr bytes.Buffer

	files, _, code := renderSARIF(&scanFlags{}, res, &stderr)
	if code != ExitOK || len(files) != 1 {
		t.Fatalf("code = %d, %d files, stderr %q", code, len(files), stderr.String())
	}

	var l sarif.Log
	if err := json.Unmarshal(files[0].Data, &l); err != nil {
		t.Fatal(err)
	}

	d := l.Runs[0].Tool.Driver.Rules[0]
	if d.DefaultConfiguration.Level != "error" || d.Properties["security-severity"] != "8.0" || d.Properties["precision"] != want.Confidence {
		t.Errorf("level %q, properties %v; want those of the rule's default severity and confidence", d.DefaultConfiguration.Level, d.Properties)
	}

	if d.ShortDescription.Text != want.Title || d.Help.Text != want.Remediation {
		t.Errorf("title %q, help %q; want the text of the rule file", d.ShortDescription.Text, d.Help.Text)
	}

	checks, _, _ := strings.Cut(d.FullDescription.Text, "…[+")
	if !strings.HasPrefix(want.Description.Checks, checks) || checks == want.Title {
		t.Errorf("fullDescription = %q, want description.checks", d.FullDescription.Text)
	}

	ref := want.References[0]
	for _, s := range []string{want.Description.Rationale, want.Description.FalsePositives, "[" + ref.Title + "](" + ref.URL + ")"} {
		if !strings.Contains(d.Help.Markdown, s) {
			t.Errorf("help.markdown lacks %q:\n%s", s, d.Help.Markdown)
		}
	}

	if r := l.Runs[0].Results[0]; r.Level != "note" || r.Properties.SecrunaSeverity != "low" {
		t.Errorf("result level %q, severity %q; want those of the finding", r.Level, r.Properties.SecrunaSeverity)
	}
}
