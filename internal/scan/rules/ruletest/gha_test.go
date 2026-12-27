// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/model"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
)

func TestGitHubActionsModel(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(p, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, "ci.yml"), []byte("on: push\njobs:\n  test:\n    steps:\n      - uses: anthropics/claude-code-action@v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	files, err := walk(context.Background(), root, nil, discover.Table(), "")
	if err != nil {
		t.Fatal(err)
	}
	u := modelUnit(context.Background(), parse.UnitInput{ID: "local/acme-app", Kind: "repository"}, files, root, parse.TrustEnv{Home: fixtureHome})
	for _, n := range u.Nodes {
		if n.Kind == parse.KindStep {
			return
		}
	}
	t.Fatal("workflow did not produce a step")
}

// TestSCN607MissingPermissionsContract exercises the null-aware
// declaration check and effective-scope evaluation against real workflows.
func TestSCN607MissingPermissionsContract(t *testing.T) {
	p := ghaPlan(t, "SCN-607")
	agent := "    steps:\n      - uses: anthropics/claude-code-action@v1\n"
	login := "      - uses: aws-actions/configure-aws-credentials@v1\n        with: {role-to-assume: acme}\n"
	for _, tc := range []struct {
		name, workflow, extra, severity string
		findings                        int
		unknown                         bool
	}{
		{name: "neither level", workflow: "jobs:\n  test:\n" + agent, findings: 1, severity: "medium", unknown: true},
		{name: "workflow read inherited", workflow: "permissions: {contents: read}\njobs:\n  test:\n" + agent},
		{name: "workflow write inherited", workflow: "permissions: {packages: write}\njobs:\n  test:\n" + agent, findings: 1, severity: "medium"},
		{name: "job overrides workflow write-all", workflow: "permissions: write-all\njobs:\n  test:\n    permissions: {contents: read}\n" + agent},
		{name: "job empty map overrides", workflow: "permissions: write-all\njobs:\n  test:\n    permissions: {}\n" + agent},
		{name: "workflow empty map", workflow: "permissions: {}\njobs:\n  test:\n" + agent},
		{name: "unrelated workflow", workflow: "jobs:\n  test:\n" + agent, extra: "permissions: {}\njobs: {}\n", findings: 1, severity: "medium", unknown: true},
		{name: "malformed job", workflow: "jobs:\n  test:\n    permissions: invalid\n" + agent, unknown: true},
		{name: "malformed workflow", workflow: "permissions: invalid\njobs:\n  test:\n" + agent, unknown: true},
		{name: "malformed level", workflow: "jobs:\n  test:\n    permissions: {packages: invalid}\n" + agent, unknown: true},
		{name: "null declaration", workflow: "jobs:\n  test:\n    permissions: null\n" + agent, unknown: true},
		{name: "unparsed workflow", workflow: "jobs: [", unknown: true},
		{name: "unknown local action", workflow: "jobs:\n  test:\n    permissions: {}\n    steps:\n      - uses: ./missing\n", unknown: true},
		{name: "unexpected read scope", workflow: "jobs:\n  test:\n    permissions: {packages: read}\n" + agent},
		{name: "multiple write scopes", workflow: "jobs:\n  test:\n    permissions: {packages: write, actions: write}\n" + agent, findings: 1, severity: "medium"},
		{name: "oidc same job", workflow: "jobs:\n  test:\n    permissions: {id-token: write}\n" + agent + login, findings: 1, severity: "high"},
		{name: "azure oidc", workflow: "jobs:\n  test:\n    permissions: {id-token: write}\n" + agent + "      - uses: azure/login@v2\n        with: {client-id: acme}\n", findings: 1, severity: "high"},
		{name: "azure login without oidc", workflow: "jobs:\n  test:\n    permissions: {id-token: write}\n" + agent + "      - uses: azure/login@v2\n        with: {creds: acme}\n", findings: 1, severity: "medium"},
		{name: "google oidc", workflow: "jobs:\n  test:\n    permissions: {id-token: write}\n" + agent + "      - uses: google-github-actions/auth@v2\n        with: {workload_identity_provider: acme}\n", findings: 1, severity: "high"},
		{name: "agent step federation", workflow: "jobs:\n  test:\n    permissions: {id-token: write}\n" + agent + "        with: {anthropic_federation_rule_id: acme}\n", findings: 1, severity: "high"},
		{name: "oidc action in other case", workflow: "jobs:\n  test:\n    permissions: {id-token: write}\n" + agent + strings.Replace(login, "aws-actions", "AWS-Actions", 1), findings: 1, severity: "high"},
		{name: "oidc another job", workflow: "jobs:\n  test:\n    permissions: {id-token: write}\n" + agent + "  deploy:\n    permissions: {id-token: write}\n    steps:\n" + login, findings: 1, severity: "medium"},
		{name: "oidc without token write", workflow: "jobs:\n  test:\n    permissions: {packages: write, id-token: read}\n" + agent + login, findings: 1, severity: "medium"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := ghaUnit(t, tc.workflow, tc.extra)
			env := rules.Env{Config: scanConfig(caseConfig{})}
			res := p.Evaluate(u, env)
			if got := len(res.NotAssessed) > 0; got != tc.unknown {
				t.Errorf("not assessed = %v, want %v", res.NotAssessed, tc.unknown)
			}
			// agent-assessment only carries an Unknown into not assessed. A
			// hit of it would be a finding without a scope problem.
			for _, h := range res.Hits {
				if h.Branch == "agent-assessment" {
					t.Errorf("branch agent-assessment matched at %s", h.Pointer)
				}
			}
			got, _, err := evaluate(t.Context(), []*rules.Plan{p}, []caseUnit{{unit: u, env: env}})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != tc.findings {
				t.Fatalf("findings = %d, want %d", len(got), tc.findings)
			}
			for _, f := range got {
				if f.Severity != tc.severity {
					t.Errorf("severity = %s, want %s", f.Severity, tc.severity)
				}
			}
			if tc.findings == 0 && tc.unknown && res.Outcome != rules.OutcomeNotAssessed {
				t.Errorf("outcome = %v, want not assessed", res.Outcome)
			}
			if tc.name == "multiple write scopes" {
				if d := cmp.Diff([]any{"actions", "packages"}, got[0].Evidence["unexpected_scopes"]); d != "" {
					t.Error(d)
				}
			}
		})
	}
}

// TestEvaluateMissingDetectorEvidence: an evidence field that the rule
// declares and the detector does not supply leaves the rule not assessed, as in
// a scan, also when the message does not name the field.
func TestEvaluateMissingDetectorEvidence(t *testing.T) {
	const workflow = "on: issue_comment\njobs:\n  audit:\n    permissions: {contents: write}\n    steps: [{run: claude -p audit}]\n"
	u := ghaTree(t, map[string]string{".github/workflows/audit.yml": workflow})
	for _, tc := range []struct {
		name, field string
		findings    int
		na          []string
	}{
		{"supplied", "gate", 1, nil},
		{"not supplied", "not_supplied", 0, []string{"SCN-601: finding construction failed: engine: rule SCN-601: " + engine.ErrEvidence.Error() + ": field not supplied by the detector"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := ghaPlan(t, "SCN-601")
			p.Rule.Report.Evidence[tc.field] = rules.Evidence{From: "detector"}
			got, na, err := evaluate(t.Context(), []*rules.Plan{p}, []caseUnit{{unit: u, env: rules.Env{Config: scanConfig(caseConfig{})}}})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != tc.findings {
				t.Errorf("findings = %d, want %d", len(got), tc.findings)
			}
			if d := cmp.Diff(tc.na, na); d != "" {
				t.Errorf("not assessed (-want +got):\n%s", d)
			}
		})
	}
}

func ghaPlan(t *testing.T, id string) *rules.Plan {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("../../../../rules", id+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := rules.Compile(data)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func ghaUnit(t *testing.T, workflow, extra string) rules.Unit {
	t.Helper()
	files := map[string]string{".github/workflows/ci.yml": "on: push\n" + workflow}
	if extra != "" {
		files[".github/workflows/other.yml"] = "on: push\n" + extra
	}
	return ghaTree(t, files)
}

// ghaTree is the modelled repository unit of the given files (path to content).
func ghaTree(t *testing.T, tree map[string]string) rules.Unit {
	t.Helper()
	root := t.TempDir()
	for name, data := range tree {
		if err := writeFile(filepath.Join(root, filepath.FromSlash(name)), []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	files, err := walk(t.Context(), root, nil, discover.Table(), "")
	if err != nil {
		t.Fatal(err)
	}
	return modelUnit(t.Context(), parse.UnitInput{ID: "local/acme-app", Kind: "repository"}, files, root, parse.TrustEnv{Home: fixtureHome})
}

// TestSCN606UnknownAndOwner pins how accept_tag_pinning_for applies: a listed
// owner lowers tag and unknown references to low, but a branch reference stays
// high, because the key accepts tag pinning only.
func TestSCN606UnknownAndOwner(t *testing.T) {
	p := ghaPlan(t, "SCN-606")
	for _, tc := range []struct{ ref, severity, confidence string }{
		{"v1", "low", "high"}, {"main", "high", "high"}, {"feature-x", "low", "medium"},
	} {
		t.Run(tc.ref, func(t *testing.T) {
			u := ghaUnit(t, "jobs:\n  test:\n    steps:\n      - uses: anthropics/claude-code-action@"+tc.ref+"\n", "")
			cfg, err := readCaseConfig("../../../../rules/SCN-606.tests/tp-3-owner")
			if err != nil {
				t.Fatal(err)
			}
			fs, na, err := evaluate(t.Context(), []*rules.Plan{p}, []caseUnit{{unit: u, env: rules.Env{Config: scanConfig(cfg)}}})
			if err != nil || len(na) != 0 || len(fs) != 1 {
				t.Fatalf("findings=%d not_assessed=%v err=%v", len(fs), na, err)
			}
			if d := cmp.Diff([]string{tc.severity, tc.confidence}, []string{fs[0].Severity, fs[0].Confidence}); d != "" {
				t.Error(d)
			}
		})
	}
	for _, wf := range []string{"jobs: [", "jobs:\n  test:\n    steps:\n      - uses: ./missing\n"} {
		res := p.Evaluate(ghaUnit(t, wf, ""), rules.Env{Config: model.NewMap(nil, model.Loc{})})
		if res.Outcome != rules.OutcomeNotAssessed {
			t.Errorf("outcome = %v, want not assessed", res.Outcome)
		}
	}
}

// TestSCN606OwnerCase: action owners are case-insensitive, so another spelling
// is still an agent action. The allow-list compares exactly, so another
// spelling is not accepted and keeps the higher severity.
func TestSCN606OwnerCase(t *testing.T) {
	p := ghaPlan(t, "SCN-606")
	for _, tc := range []struct{ owner, severity string }{{"Anthropics", "low"}, {"anthropics", "medium"}} {
		t.Run(tc.owner, func(t *testing.T) {
			u := ghaUnit(t, "jobs:\n  test:\n    steps:\n      - uses: Anthropics/Claude-Code-Action@v1\n", "")
			cfg := scanConfig(caseConfig{AcceptTagPinningFor: []string{tc.owner}})
			fs, na, err := evaluate(t.Context(), []*rules.Plan{p}, []caseUnit{{unit: u, env: rules.Env{Config: cfg}}})
			if err != nil || len(na) != 0 || len(fs) != 1 {
				t.Fatalf("findings=%d not_assessed=%v err=%v", len(fs), na, err)
			}
			if fs[0].Severity != tc.severity {
				t.Errorf("severity = %s, want %s", fs[0].Severity, tc.severity)
			}
		})
	}
}

// TestGitHubActionsLocalReads: the harness follows a local composite action and
// a local reusable workflow to the agent step in them. A composite action
// nested in another one is not read, which is not assessed and never clean.
func TestGitHubActionsLocalReads(t *testing.T) {
	const (
		workflow  = ".github/workflows/ci.yml"
		composite = "runs:\n  using: composite\n  steps:\n      - uses: "
		calls     = "on: push\njobs:\n  test:\n    permissions: {packages: write}\n    steps:\n      - uses: ./.github/actions/review\n"
	)
	for _, tc := range []struct {
		name     string
		tree     map[string]string
		findings int
		unknown  bool
	}{
		{name: "composite", tree: map[string]string{
			workflow:                            calls,
			".github/actions/review/action.yml": composite + "anthropics/claude-code-action@main\n",
		}, findings: 1},
		{name: "composite without agent", tree: map[string]string{
			workflow:                            calls,
			".github/actions/review/action.yml": composite + "actions/checkout@main\n",
		}},
		{name: "nested composite", tree: map[string]string{
			workflow:                            calls,
			".github/actions/review/action.yml": composite + "./.github/actions/inner\n",
			".github/actions/inner/action.yml":  composite + "anthropics/claude-code-action@main\n",
		}, unknown: true},
		{name: "reusable workflow", tree: map[string]string{
			workflow:                       "on: push\njobs:\n  test:\n    permissions: {packages: write}\n    uses: ./.github/workflows/review.yml\n",
			".github/workflows/review.yml": "on: workflow_call\njobs:\n  review:\n    steps:\n      - uses: anthropics/claude-code-action@main\n",
		}, findings: 1},
	} {
		for _, id := range []string{"SCN-606", "SCN-607"} {
			t.Run(tc.name+"/"+id, func(t *testing.T) {
				res := ghaPlan(t, id).Evaluate(ghaTree(t, tc.tree), rules.Env{Config: scanConfig(caseConfig{})})
				hits, unknown := 0, false
				for _, h := range res.Hits {
					if h.Node.File == workflow {
						hits++
					}
				}
				for _, n := range res.NotAssessed {
					unknown = unknown || n.Path == workflow
				}
				if hits != tc.findings || unknown != tc.unknown {
					t.Errorf("hits in %s = %d, not assessed = %v; want %d, %v", workflow, hits, unknown, tc.findings, tc.unknown)
				}
			})
		}
	}
}

// TestSCN607NotAssessedExpectations keeps explicit incomplete-assessment
// expectations exact; they cannot hide unexpected or missing records, and
// they do not excuse the findings of a negative case.
func TestSCN607NotAssessedExpectations(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	p := ghaPlan(t, "SCN-607")
	for _, tc := range []struct {
		name, config string
		negative     bool
		wantError    string // a part of the error, "" for none
	}{
		{name: "exact", config: "expected_not_assessed: ['SCN-607 .github/workflows/ci.yml: rule_skipped']\n"},
		{name: "unexpected record", config: "{}\n", wantError: "not assessed, so no finding is not a result: "},
		{name: "wrong reason", config: "expected_not_assessed: ['SCN-607 .github/workflows/ci.yml: input_unparsed']\n", wantError: "want expected_not_assessed ["},
		{name: "missing record", config: "expected_not_assessed: ['SCN-607 .github/workflows/ci.yml: rule_skipped', extra]\n", wantError: "want expected_not_assessed ["},
		{name: "negative case", config: "expected_not_assessed: ['SCN-607 .github/workflows/ci.yml: rule_skipped']\n", negative: true, wantError: "true_negative case has 0 expected and 1 actual findings of SCN-607"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.CopyFS(dir, os.DirFS("../../../../rules/SCN-607.tests/tp-1-absent")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "case.yaml"), []byte(tc.config), 0o600); err != nil {
				t.Fatal(err)
			}
			kind := KindTruePositive
			if tc.negative {
				kind = KindTrueNegative
				if err := os.WriteFile(filepath.Join(dir, "expected.json"), []byte("[]\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, err := Verify(t.Context(), set, Case{Rule: p.Rule, Test: rules.Test{Case: tc.name, Kind: kind}, Dir: dir}, t.TempDir())
			if (err != nil) != (tc.wantError != "") || err != nil && !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("Verify = %v, want error %q", err, tc.wantError)
			}
		})
	}
}
