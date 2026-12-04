// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
)

// TestScanJSONWorkflowWithoutPermissions: a GitHub Actions workflow without a
// top-level permissions: block makes SCN-607 not assessed, and the JSON
// output still validates against scan-v1. The model reason
// default_workflow_permissions_unknown is outside the closed reason list of
// scan-engine §4.5 item 1, so it is reported as requires_flag with the
// original reason in detail.
func TestScanJSONWorkflowWithoutPermissions(t *testing.T) {
	bin := buildBinary(t)
	repo := t.TempDir()
	gitRepo(t, repo, "app")

	workflow := "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo ok\n"
	dir := filepath.Join(repo, ".github", "workflows")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ci.yml"), []byte(workflow), 0o600); err != nil {
		t.Fatal(err)
	}

	got := runBinary(t, bin, repo, "scan", repo, "--scope", "repo", "--output", "json", "--fail-on", "none", "--deterministic", "--today", "2026-11-30")
	if got.code != 0 {
		t.Fatalf("exit %d, want 0; stderr: %s", got.code, got.stderr)
	}
	if err := schema.Validate("scan-v1", []byte(got.stdout)); err != nil {
		t.Fatalf("output does not match scan-v1: %v", err)
	}

	var doc struct {
		NotAssessed []schema.NotAssessed `json:"not_assessed"`
	}
	if err := json.Unmarshal([]byte(got.stdout), &doc); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(doc.NotAssessed, func(n schema.NotAssessed) bool {
		return n.RuleID == "SCN-607" && n.Reason == "requires_flag" && n.Detail == "default_workflow_permissions_unknown"
	}) {
		t.Fatalf("not_assessed = %+v, want SCN-607 requires_flag with detail default_workflow_permissions_unknown", doc.NotAssessed)
	}
}
