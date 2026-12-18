// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
	"github.com/secruna/secruna/internal/scan/sarif"
	"github.com/secruna/secruna/pkg/schema"
)

// TestMCPToolTextOutputs: the SCN-511 finding of the ~/.ssh/id_rsa case
// reaches every output format with its description hash, and neither the
// full description nor its text after the preview appears in any of them.
func TestMCPToolTextOutputs(t *testing.T) {
	t.Parallel()
	var cat rules.Catalogue
	set, err := cat.All()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == "SCN-511" })
	if i < 0 {
		t.Fatal("SCN-511 is not a built-in rule")
	}
	r := set[i]
	tc := r.Tests[slices.IndexFunc(r.Tests, func(tc rules.Test) bool { return tc.Case == "tp-1-ssh-key-read" })]
	c, work := ruletest.NewCase(rulesDir, r, tc), t.TempDir()
	if _, err := ruletest.Verify(t.Context(), set, c, work); err != nil {
		t.Fatal(err)
	}
	var recorded struct {
		Result struct {
			Tools []struct{ Description string } `json:"tools"`
		} `json:"result"`
	}
	raw, err := os.ReadFile(filepath.Join(c.Dir, "introspect", "acme.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &recorded); err != nil || len(recorded.Result.Tools) == 0 {
		t.Fatalf("recorded tools/list: %v", err)
	}
	desc := recorded.Result.Tools[0].Description
	escaped, _ := json.Marshal(desc)
	// A phrase from the end of the description, beyond any 120-character preview.
	tail := []byte("how adding two numbers is done mathematically")

	finals, nodes, err := ruletest.ScanMaterialised(t.Context(), c, work)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(finals)
	if err != nil {
		t.Fatal(err)
	}
	var findings []schema.Finding
	if err := json.Unmarshal(data, &findings); err != nil || len(findings) != 1 {
		t.Fatalf("findings = %d (%v); want 1", len(findings), err)
	}
	result, err := report.Assemble(report.Input{
		Tool:     report.Tool{Version: "0.1.0", RulesVersion: "2026.11", RulesCount: 1, Feed: report.Feed{Version: 1, PublishedAt: "2026-11-01T00:00:00.000Z", Source: "embedded"}},
		Run:      report.Run{Scope: "all", Mode: "local", Complete: true, Deterministic: true, FailOn: "high", ExitCode: 1},
		Findings: findings,
		Nodes:    slices.DeleteFunc(slices.Clone(nodes), func(n model.Node) bool { return n.File == "" || n.Client == "cross-tool" }),
		Rules:    []report.RuleInfo{{ID: r.ID, ASI: r.ASI}},
		Units:    []report.Unit{{ID: findings[0].Unit, Kind: "repository"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, renderer := range []struct {
		name   string
		render func() ([]byte, error)
	}{
		{"table", func() ([]byte, error) { return report.RenderTable(result, report.TableOptions{Width: 200}) }},
		{"md", func() ([]byte, error) { return report.RenderMarkdown(result, report.MarkdownOptions{}) }},
		{"json", func() ([]byte, error) { return report.RenderJSON(result) }},
		{"sarif", func() ([]byte, error) { return sarif.Render(&result, sarif.Options{IncludeUser: true}) }},
	} {
		t.Run(renderer.name, func(t *testing.T) {
			out, err := renderer.render()
			if err != nil {
				t.Fatal(err)
			}
			if len(out) == 0 {
				t.Fatal("renderer wrote nothing")
			}
			if bytes.Contains(out, []byte(desc)) || bytes.Contains(out, escaped[1:len(escaped)-1]) || bytes.Contains(out, tail) {
				t.Error("output carries the full description")
			}
			if renderer.name == "json" && !bytes.Contains(out, []byte("sha256:52ef471624b92fcc")) {
				t.Error("JSON output lacks the description hash")
			}
		})
	}
}
