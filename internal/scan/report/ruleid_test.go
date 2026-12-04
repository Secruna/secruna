// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"encoding/json"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
	"github.com/secruna/secruna/internal/scan/sarif"
	"github.com/secruna/secruna/pkg/schema"
)

// TestFindingRuleIDs (NFR-0.11) scans true-positive
// cases of the co-located rule corpus (see the selection below) with the real producers and rules, assembles the
// result as the scan command does, and renders it in all four formats. Every
// finding record of every renderer must carry the rule id of its finding,
// one record per finding, and every id must be a catalogue rule, which is
// what `secruna rules show` reads (internal/cli TestRulesCommands/show).
// User-scope and managed findings are included: SARIF renders them with
// --sarif-include-user, the table with info findings shown.
func TestFindingRuleIDs(t *testing.T) {
	t.Parallel()
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	infos := make([]report.RuleInfo, 0, len(set))
	for _, r := range set {
		infos = append(infos, report.RuleInfo{ID: r.ID, ASI: r.ASI})
	}
	rulesDir := filepath.Join("..", "..", "..", "rules")
	var (
		mu     sync.Mutex
		total  int
		scopes = map[string]bool{}
	)
	t.Cleanup(func() {
		if total == 0 {
			t.Error("empty finding corpus")
		}
		for _, scope := range []string{"project", "user", "managed"} {
			if !scopes[scope] {
				t.Errorf("corpus rendered no %s-scope finding", scope)
			}
		}
	})
	for _, r := range set {
		first := true
		for _, tc := range r.Tests {
			// A true-negative case has no finding record; TestRules in
			// internal/scan/rules proves it yields none. Each case is
			// scanned twice (Verify materialises it), so the test takes the
			// first true-positive case of every rule and every user or
			// managed one, the record kinds a renderer may treat apart.
			// ScanMaterialised refuses not_assessed records, so a case that
			// lists expected_not_assessed is not a representative.
			if tc.Kind != ruletest.KindTruePositive ||
				!first && !strings.Contains(tc.Case, "user") && !strings.Contains(tc.Case, "managed") {
				continue
			}
			c := ruletest.NewCase(rulesDir, r, tc)
			expectsNA, err := c.ExpectsNotAssessed()
			if err != nil {
				t.Fatalf("%s/%s: %v", r.ID, tc.Case, err)
			}
			if expectsNA {
				continue
			}
			first = false
			t.Run(r.ID+"/"+tc.Case, func(t *testing.T) {
				t.Parallel()
				work := t.TempDir()
				if _, err := ruletest.Verify(t.Context(), set, c, work); err != nil {
					t.Fatal(err)
				}
				finals, nodes, err := ruletest.ScanMaterialised(t.Context(), c, work)
				if err != nil {
					t.Fatal(err)
				}
				data, err := json.Marshal(finals)
				if err != nil {
					t.Fatal(err)
				}
				var findings []schema.Finding
				if err := json.Unmarshal(data, &findings); err != nil {
					t.Fatal(err)
				}
				if len(findings) == 0 {
					t.Fatal("true-positive case yields no finding")
				}
				res := assembleCase(t, findings, nodes, infos)
				var want []string
				for _, f := range findings {
					if f.RuleID == "" {
						t.Fatal("scanned finding has no rule_id")
					}
					want = append(want, f.RuleID)
				}
				slices.Sort(want)
				for _, renderer := range []struct {
					name   string
					render func() ([]byte, error)
				}{
					{"json", func() ([]byte, error) { return report.RenderJSON(res) }},
					{"sarif", func() ([]byte, error) { return sarif.Render(&res, sarif.Options{IncludeUser: true}) }},
					{"md", func() ([]byte, error) { return report.RenderMarkdown(res, report.MarkdownOptions{}) }},
					{"table", func() ([]byte, error) {
						return report.RenderTable(res, report.TableOptions{ShowInfo: true, Width: 200})
					}},
				} {
					out, err := renderer.render()
					if err != nil {
						t.Fatalf("%s: %v", renderer.name, err)
					}
					ids := findingRecordIDs(t, renderer.name, out)
					slices.Sort(ids)
					if diff := cmp.Diff(want, ids); diff != "" {
						t.Fatalf("%s finding rule ids (-want +got): %s", renderer.name, diff)
					}
					for _, id := range ids {
						i := slices.IndexFunc(set, func(rule *rules.Rule) bool { return rule.ID == id })
						if i < 0 || set[i].Description.Checks == "" {
							t.Fatalf("rule %s is not explained by the catalogue", id)
						}
					}
				}
				mu.Lock()
				defer mu.Unlock()
				total += len(findings)
				for _, f := range findings {
					scopes[f.Scope] = true
				}
			})
		}
		if first {
			t.Errorf("%s has no true-positive case without expected_not_assessed; no rule may drop out of the corpus", r.ID)
		}
	}
}

// assembleCase builds the scan result of one case as internal/cli does: the
// units of the findings, every model node of a file, and absolute paths
// registered as system paths.
func assembleCase(t *testing.T, findings []schema.Finding, nodes []model.Node, infos []report.RuleInfo) schema.Result {
	t.Helper()
	in := report.Input{
		Tool:     report.Tool{Version: "0.1.0", RulesVersion: "2026.11", RulesCount: len(infos), Feed: report.Feed{Version: 1, PublishedAt: "2026-11-01T00:00:00.000Z", Source: "embedded"}},
		Run:      report.Run{Scope: "all", Mode: "local", Complete: true, Deterministic: true, FailOn: "high", ExitCode: 1},
		Findings: findings,
		Rules:    infos,
	}
	// As internal/cli assemble: nodes of a file of an inventory client.
	for _, n := range nodes {
		if n.File != "" && slices.Contains(inventoryClients, n.Client) {
			in.Nodes = append(in.Nodes, n)
			addSystemPath(&in.Paths, n.File)
		}
	}
	for _, f := range findings {
		if !slices.ContainsFunc(in.Units, func(u report.Unit) bool { return u.ID == f.Unit }) {
			kind := "repository"
			if f.Unit == "user" {
				kind = "user"
			}
			in.Units = append(in.Units, report.Unit{ID: f.Unit, Kind: kind})
		}
		addSystemPath(&in.Paths, f.Location.Path)
		for _, l := range f.RelatedLocations {
			addSystemPath(&in.Paths, l.Path)
		}
	}
	res, err := report.Assemble(in)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// inventoryClients mirrors internal/cli inventoryClient: files of no agent
// client are not inventory clients.
var inventoryClients = []string{"claude-code", "claude-desktop", "codex", "copilot", "cursor", "gemini-cli", "generic", "github-actions", "vscode", "windsurf"} //nolint:gochecknoglobals // read-only test table

// addSystemPath registers an absolute case path (POSIX or drive letter) as
// a system path, the form the corpus's fixed user and managed paths take.
func addSystemPath(m *report.PathMap, p string) {
	if !strings.HasPrefix(p, "/") && (len(p) < 2 || p[1] != ':') {
		return
	}
	p = path.Clean(strings.ReplaceAll(p, `\`, "/"))
	if !slices.Contains(m.System, p) {
		m.System = append(m.System, p)
	}
}

func findingRecordIDs(t *testing.T, format string, out []byte) []string {
	t.Helper()
	var ids []string
	switch format {
	case "json":
		var doc struct {
			Findings []struct {
				ID string `json:"rule_id"`
			} `json:"findings"`
		}
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatal(err)
		}
		for _, f := range doc.Findings {
			ids = append(ids, f.ID)
		}
	case "sarif":
		var doc struct {
			Runs []struct {
				Results []struct {
					ID string `json:"ruleId"`
				} `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatal(err)
		}
		for _, run := range doc.Runs {
			for _, f := range run.Results {
				ids = append(ids, f.ID)
			}
		}
	default:
		pattern := `(?m)^(?:CRITICAL|HIGH|MEDIUM|LOW|INFO) +([^ ]+)`
		if format == "md" {
			pattern = `(?m)^### (?:CRITICAL|HIGH|MEDIUM|LOW|INFO) · ([^ ]+)`
		}
		for _, match := range regexp.MustCompile(pattern).FindAllSubmatch(out, -1) {
			ids = append(ids, string(match[1]))
		}
	}
	return ids
}
