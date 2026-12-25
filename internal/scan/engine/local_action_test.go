// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// Unread local actions are missing input, not crashed detectors.
// The readable control uses the committed action, including its scripts.
func TestLocalActionProduction(t *testing.T) {
	ids := []string{"SCN-603", "SCN-605", "SCN-606", "SCN-609"}
	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}
	selected := slices.DeleteFunc(all, func(r *rules.Rule) bool { return !slices.Contains(ids, r.ID) })
	if len(selected) != len(ids) {
		t.Fatal("required rules missing")
	}
	for _, state := range []string{"missing", "malformed", "readable"} {
		t.Run(state, func(t *testing.T) {
			root := t.TempDir()
			for _, dir := range []string{".git", ".github/workflows"} {
				if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
					t.Fatal(err)
				}
			}
			const workflow = "on: push\npermissions: {contents: read}\njobs:\n  scan:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./dist/action-mirror\n"
			if err := os.WriteFile(filepath.Join(root, ".github/workflows/audit.yml"), []byte(workflow), 0o600); err != nil {
				t.Fatal(err)
			}
			if state != "missing" {
				action := filepath.Join(root, "dist/action-mirror")
				if err := os.CopyFS(action, os.DirFS("../../../integrations/scan-action")); err != nil {
					t.Fatal(err)
				}
				if state == "malformed" {
					if err := os.WriteFile(filepath.Join(action, "action.yml"), []byte("runs: [\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			res, err := engine.Scan(t.Context(), engine.Options{Paths: []string{root}, Rules: selected, Scope: "repo"})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Findings) != 0 || !res.Complete || len(res.Units) != 1 {
				t.Fatalf("findings=%d complete=%v units=%d", len(res.Findings), res.Complete, len(res.Units))
			}
			unit := res.Units[0].ID
			var wantNA []schema.NotAssessed
			var wantDiag []schema.Diagnostic
			if state != "readable" {
				for _, id := range ids {
					wantNA = append(wantNA, schema.NotAssessed{RuleID: id, Unit: unit, Path: ".github/workflows/audit.yml", Reason: "input_unparsed", Detail: "local_action_unread"})
					wantDiag = append(wantDiag, schema.Diagnostic{Code: "parse_error", Class: "error", Unit: unit, RuleID: id, Path: ".github/workflows/audit.yml", Message: "local action definition could not be parsed"})
				}
				action := schema.Diagnostic{Code: "parse_error", Class: "error", Unit: unit, Path: "dist/action-mirror/action.yml", Message: "local action or workflow file could not be read"}
				if state == "malformed" {
					action.Line, action.Message = 1, "did not find expected node content"
				}
				wantDiag = append(wantDiag, action)
			}
			if diff := cmp.Diff(wantNA, res.NotAssessed); diff != "" {
				t.Errorf("not assessed (-want +got): %s", diff)
			}
			if diff := cmp.Diff(wantDiag, res.Diagnostics); diff != "" {
				t.Errorf("diagnostics (-want +got): %s", diff)
			}
			out, err := report.Assemble(report.Input{
				Tool:     report.Tool{Version: "0.1.0", RulesVersion: "2026.12", RulesCount: len(selected), Feed: report.Feed{Version: 1, PublishedAt: "2026-12-01T00:00:00.000Z", Source: "embedded"}},
				Run:      report.Run{Scope: "repo", Mode: "local", Deterministic: true, Complete: res.Complete, FailOn: "low"},
				Units:    []report.Unit{{ID: unit, Kind: "repository"}},
				Findings: res.Findings, NotAssessed: res.NotAssessed, Diagnostics: res.Diagnostics,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := report.RenderJSON(out); err != nil {
				t.Fatalf("scan-v1 validation: %v", err)
			}
		})
	}
}
