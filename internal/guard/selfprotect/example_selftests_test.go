// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
)

// realBuiltin is the built-in layer of guard-runtime §10.2 as the binary builds it, for the
// synthetic device of the self-test: Guard's home below the synthetic home, no applied.json.
func realBuiltin(t *testing.T) *policy.Document {
	t.Helper()

	ctx := action.PathContext{OS: "linux", Home: policy.SyntheticHome}
	d, err := selfprotect.Builtin(selfprotect.Host{
		OS: "linux", Home: policy.SyntheticHome, GuardHome: policy.SyntheticHome + "/.secruna", Env: map[string]string{},
		Resolve: func(p string) (string, bool) {
			n, info := action.NormalisePath(p, ctx)
			return n, !info.Unresolved
		},
	})
	if err != nil {
		t.Fatalf("selfprotect.Builtin: %v", err)
	}

	return d
}

func parseExample(t *testing.T, file string, l policy.Layer, text string) *policy.Document {
	t.Helper()

	d, err := policy.Parse([]byte(text), policy.Options{File: file, Layer: l})
	if err != nil {
		t.Fatalf("Parse %s: %v", file, err)
	}

	return d
}

// TestExampleSelfTestsRealBuiltin: acceptance criterion 1 against the full built-in layer the
// binary carries, not the fixture of the rules the examples reach.
func TestExampleSelfTestsRealBuiltin(t *testing.T) {
	const dir = "../../../docs/examples/policy"

	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}

		return string(b)
	}

	org := strings.Replace(read("02-org-approvers.yaml"), "relaxable_by: [team]", "relaxable_by: [team, repo, user]", 1)
	base := map[string][]policy.Source{
		"02":  {{Doc: parseExample(t, "02-org-approvers.yaml", policy.LayerOrg, read("02-org-approvers.yaml"))}},
		"02r": {{Doc: parseExample(t, "02-org-approvers.yaml", policy.LayerOrg, org)}},
	}

	runs := []struct {
		file  string
		layer policy.Layer
		team  string
		base  string
	}{
		{"08a-team-payments.yaml", policy.LayerTeam, "payments", "02"},
		{"08b-team-docs.yaml", policy.LayerTeam, "docs", "02"},
		{"08c-team-docs-rejected.yaml", policy.LayerTeam, "docs", "02"},
		{"09-repo-exception.yaml", policy.LayerRepo, "", "02r"},
		{"11-user-exceptions.yaml", policy.LayerUser, "", "02r"},
	}
	for _, f := range []string{"01-baseline", "02-org-approvers", "03-unattended-strict", "04-mcp-governed", "05-paths", "06-network", "07-secrets", "10-observe-rollout"} {
		runs = append(runs, struct {
			file  string
			layer policy.Layer
			team  string
			base  string
		}{f + ".yaml", policy.LayerOrg, "", ""})
	}

	builtin, total := realBuiltin(t), 0

	for _, r := range runs {
		results := policy.RunTests(policy.Source{Doc: parseExample(t, r.file, r.layer, read(r.file)), Team: r.team}, policy.TestOptions{Builtin: builtin, Base: base[r.base]})
		total += len(results)

		for _, res := range results {
			if res.Failure != nil {
				t.Errorf("%s: %s", r.file, res.Failure)
			}
		}
	}

	if total != 75 {
		t.Errorf("ran %d embedded tests; the examples hold 75", total)
	}
}
