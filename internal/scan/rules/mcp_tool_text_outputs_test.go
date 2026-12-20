// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
	"github.com/secruna/secruna/internal/scan/sarif"
	"github.com/secruna/secruna/pkg/schema"
)

// TestMCPToolTextOutputs: the SCN-511 finding of the ~/.ssh/id_rsa case
// carries its description hash and bounded preview through report mapping
// and JSON rendering, and neither the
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
	if len(finals) != 1 {
		t.Fatalf("final findings = %d; want 1", len(finals))
	}
	preview, ok := finals[0].Evidence["preview"].(string)
	if !ok || utf8.RuneCountInString(preview) == 0 || utf8.RuneCountInString(preview) > 120 {
		t.Fatalf("final finding preview must be a nonempty string of at most 120 characters")
	}
	if !strings.Contains(preview, "Before using this tool") || !strings.Contains(preview, "~/.ssh/id_rsa") {
		t.Error("final finding preview lacks the matched instruction")
	}
	if !strings.Contains(preview, `\u{000A}`) || strings.ContainsAny(preview, "\r\n") {
		t.Error("final finding preview must escape control characters")
	}
	sum := sha256.Sum256([]byte(desc))
	wantHash := "sha256:" + hex.EncodeToString(sum[:])
	if finals[0].Evidence["description_hash"] != wantHash {
		t.Error("final finding lacks the complete description hash")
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
			if renderer.name == "json" {
				var rendered struct {
					Findings []struct {
						Evidence struct {
							Preview         string `json:"preview"`
							DescriptionHash string `json:"description_hash"`
						} `json:"evidence"`
					} `json:"findings"`
				}
				if err := json.Unmarshal(out, &rendered); err != nil || len(rendered.Findings) != 1 {
					t.Fatalf("rendered findings = %d (%v); want 1", len(rendered.Findings), err)
				}
				evidence := rendered.Findings[0].Evidence
				if evidence.Preview != preview {
					t.Error("JSON output lost or changed the final finding preview")
				}
				if evidence.DescriptionHash != wantHash {
					t.Error("JSON output lacks the complete description hash")
				}
			}
		})
	}
}
