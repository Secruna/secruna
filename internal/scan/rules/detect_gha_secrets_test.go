// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

func ghaSecretsInput(t *testing.T, source string, read func(string, int64) ([]byte, error)) rules.DetectInput {
	t.Helper()
	p := parse.ModelWorkflowSteps(t.Context(), parse.UnitInput{ID: "local/acme-app"}, parse.FileInput{Path: ".github/workflows/ci.yml", Client: "github-actions", Parsed: true, Data: []byte(source)}, parse.StepInput{ReadFile: read})
	if len(p.Unparsed) != 0 {
		t.Fatalf("unparsed fixture: %+v", p.Unparsed)
	}
	return rules.DetectInput{Unit: "local/acme-app", Nodes: model.NewIndex(p.Nodes...), Lists: rules.BuiltinLists()}
}

// scn608 returns the catalogue rule; the test fails when it is not loaded.
func scn608(t *testing.T) *rules.Rule {
	t.Helper()
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range set {
		if r.ID == "SCN-608" {
			return r
		}
	}
	t.Fatal("SCN-608 is not in the catalogue")
	return nil
}

// hitSummary is level|names|pat|confidence of a hit. For these detector-only
// assertions an absent override is displayed as high, independent of rule defaults.
func hitSummary(h rules.DetectHit) string {
	level, _ := h.Evidence["level"].Str()
	var names []string
	for _, v := range h.Evidence["secret_names"].Items() {
		s, _ := v.Str()
		names = append(names, s)
	}
	pat, _ := h.Evidence["pat_suspected"].Bool()
	confidence := h.Confidence
	if confidence == "" {
		confidence = "high"
	}
	return level + "|" + strings.Join(names, ",") + "|" + strconv.FormatBool(pat) + "|" + confidence
}

func TestGHASecretExposureFixtures(t *testing.T) {
	root := "../../../rules/SCN-608.tests"
	rule := scn608(t)
	var cases []string
	for _, tc := range rule.Tests {
		cases = append(cases, tc.Case)
	}
	if len(cases) < 6 {
		t.Fatalf("SCN-608 lists %d cases, want at least 6", len(cases))
	}
	dirs, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, dir := range dirs {
		found = append(found, dir.Name())
	}
	if diff := cmp.Diff(slices.Sorted(slices.Values(cases)), found); diff != "" {
		t.Fatalf("fixture directories differ from the rule's tests (-rule +dirs): %s", diff)
	}
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			tree := filepath.Join(root, name, "tree")
			read := func(name string, _ int64) ([]byte, error) {
				return os.ReadFile(filepath.Join(tree, strings.Replace(name, ".github/", "dot-github/", 1)))
			}
			source, err := read(".github/workflows/ci.yml", 0)
			if err != nil {
				t.Fatal(err)
			}
			in := ghaSecretsInput(t, string(source), read)
			out := dettest.Run(t, rules.GHASecretExposure{}, in)
			if len(out.Unassessed) != 0 {
				t.Fatalf("unassessed: %+v", out.Unassessed)
			}
			data, err := os.ReadFile(filepath.Join(root, name, "expected.json"))
			if err != nil {
				t.Fatal(err)
			}
			var want []struct {
				RuleID     string `json:"rule_id"`
				Unit       string `json:"unit"`
				Severity   string `json:"severity"`
				Confidence string `json:"confidence"`
				Location   struct {
					Path string `json:"path"`
				} `json:"location"`
				Evidence map[string]any `json:"evidence"`
			}
			if err := json.Unmarshal(data, &want); err != nil {
				t.Fatal(err)
			}
			if len(out.Hits) != len(want) {
				t.Fatalf("hits: got %d, want %d", len(out.Hits), len(want))
			}
			for i, hit := range out.Hits {
				w := want[i]
				if w.RuleID != rule.ID || w.Unit != in.Unit || w.Severity != rule.Severity.Default || w.Location.Path != hit.Location.Path {
					t.Errorf("finding %d: expected rule=%s unit=%s severity=%s path=%s; detector gives %s %s %s %s",
						i, w.RuleID, w.Unit, w.Severity, w.Location.Path, rule.ID, in.Unit, rule.Severity.Default, hit.Location.Path)
				}
				b, err := json.Marshal(hit.Evidence)
				if err != nil {
					t.Fatal(err)
				}
				var got map[string]any
				if err := json.Unmarshal(b, &got); err != nil {
					t.Fatal(err)
				}
				if diff := cmp.Diff(w.Evidence, got); diff != "" {
					t.Errorf("evidence (-want +got): %s", diff)
				}
				scored, err := engine.Score(engine.Input{Rule: rule, DetectorConfidence: hit.Confidence})
				if err != nil {
					t.Fatal(err)
				}
				if scored.Finding.Confidence != w.Confidence {
					t.Errorf("confidence = %s, want %s", scored.Finding.Confidence, w.Confidence)
				}
				if engine.CountsForFailOn(engine.Final{Finding: scored.Finding}, "info") {
					t.Error("low-confidence finding counts for --fail-on")
				}
			}
		})
	}
}

func TestGHASecretExposureExpressions(t *testing.T) {
	for _, tc := range []struct {
		name, field string
		hits        []string // hitSummary of each hit, sorted
		unknown     int
	}{
		{"boolean presence", `env: {HAS_TOKEN: "${{ secrets.ACME_TOKEN != '' }}"}`, nil, 0},
		{"boolean absent bracket", `env: {HAS_TOKEN: "${{ secrets['ACME_TOKEN'] == '' }}"}`, nil, 0},
		{"boolean plus exposed value", `env: {TOKEN: "${{ secrets.ACME_TOKEN != '' && secrets.ACME_TOKEN }}"}`, []string{"step|ACME_TOKEN|false|high"}, 0},
		{"separate expressions", `env: {TOKEN: "${{ secrets.ACME_TOKEN != '' }}${{ secrets.NPM_TOKEN }}"}`, []string{"step|NPM_TOKEN|false|high"}, 0},
		{"incomplete comparison", `env: {TOKEN: "${{ secrets.ACME_TOKEN != }}"}`, []string{"step|ACME_TOKEN|false|high"}, 0},
		{"noncredential with", `with: {prompt: "${{ secrets.NPM_TOKEN }}"}`, []string{"step|NPM_TOKEN|false|high"}, 0},
		{"credential env stays exposed", `env: {anthropic_api_key: "${{ secrets.ANTHROPIC_API_KEY }}"}`, []string{"step|ANTHROPIC_API_KEY|false|high"}, 0},
		{"bracket and case", `with: {github_token: "${{ secrets['bot_token'] }}"}`, []string{"step|bot_token|true|low"}, 0},
		{"personal", `with: {github_token: "${{ secrets.PERSONAL }}"}`, []string{"step|PERSONAL|true|low"}, 0},
		{"gh token", `with: {github_token: "${{ secrets.GH_TOKEN }}"}`, []string{"step|GH_TOKEN|true|low"}, 0},
		{"ordinary name", `with: {github_token: "${{ secrets.ACME_TOKEN }}"}`, []string{"step|ACME_TOKEN|false|high"}, 0},
		{"PAT in env", `env: {TOKEN: "${{ secrets.BOT_PAT }}"}`, []string{"step|BOT_PAT|false|high"}, 0},
		{"PAT beside certain exposure", `with: {github_token: "${{ secrets.BOT_PAT }}", prompt: "${{ secrets.NPM_TOKEN }}"}`, []string{"step|BOT_PAT|true|low", "step|NPM_TOKEN|false|high"}, 0},
		{"app token", `with: {github_token: "${{ steps.app.outputs.token }}"}`, nil, 0},
		{"quoted text", `with: {prompt: "${{ 'secrets.NPM_TOKEN' }}"}`, nil, 0},
		{"whole context", `env: {ALL: "${{ toJSON(secrets) }}"}`, []string{"step|*|false|high"}, 0},
		{"unknown env", `env: "${{ inputs.env }}"`, nil, 1},
		{"broken expression", `env: {TOKEN: "${{ secrets.NPM_TOKEN"}`, nil, 1},
		{"oversized", `env: {TOKEN: "` + strings.Repeat("x", rules.MaxMatchInput+1) + `"}`, nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "on: push\njobs:\n  agent:\n    steps:\n      - uses: anthropics/claude-code-action@v1\n        " + tc.field + "\n"
			out := dettest.Run(t, rules.GHASecretExposure{}, ghaSecretsInput(t, source, nil))
			if len(out.Unassessed) != tc.unknown {
				t.Fatalf("unknown=%d", len(out.Unassessed))
			}
			var got []string
			for _, h := range out.Hits {
				got = append(got, hitSummary(h))
			}
			slices.Sort(got)
			if diff := cmp.Diff(tc.hits, got); diff != "" {
				t.Errorf("hits (-want +got): %s", diff)
			}
		})
	}
}

// TestGHASecretExposureCLICredentials: the environment variable an agent
// command line reads its own model credential from is not an additional
// secret at step level. Anything else in that environment stays a finding.
func TestGHASecretExposureCLICredentials(t *testing.T) {
	for _, tc := range []struct {
		name, run, env string
		want           []string
	}{
		{"claude key", "claude -p acme", `ANTHROPIC_API_KEY: "${{ secrets.MODEL_KEY }}"`, nil},
		{"claude token", "claude -p acme", `ANTHROPIC_AUTH_TOKEN: "${{ secrets.MODEL_KEY }}"`, nil},
		{"claude oauth", "claude -p acme", `CLAUDE_CODE_OAUTH_TOKEN: "${{ secrets['MODEL_KEY'] }}"`, nil},
		{"codex", "codex exec acme", `OPENAI_API_KEY: "${{ secrets.MODEL_KEY }}"`, nil},
		{"gemini", "gemini -p acme", `GEMINI_API_KEY: "${{ secrets.MODEL_KEY }}", GOOGLE_API_KEY: "${{ secrets.OTHER_KEY }}"`, nil},
		{"copilot", "copilot -p acme", `COPILOT_GITHUB_TOKEN: "${{ secrets.COPILOT_GITHUB_TOKEN }}"`, nil},
		{"cursor", "cursor-agent -p acme", `CURSOR_API_KEY: "${{ secrets.MODEL_KEY }}"`, nil},
		{"extra secret", "copilot -p acme", `COPILOT_GITHUB_TOKEN: "${{ secrets.MODEL_KEY }}", GH_TOKEN: "${{ secrets.BOT_PAT }}"`, []string{"step|BOT_PAT|false|high"}},
		{"personal token as model credential", "copilot -p acme", `COPILOT_GITHUB_TOKEN: "${{ secrets.BOT_PAT }}"`, []string{"step|BOT_PAT|false|high"}},
		{"credential of another agent", "claude -p acme", `OPENAI_API_KEY: "${{ secrets.MODEL_KEY }}"`, []string{"step|MODEL_KEY|false|high"}},
		{"other case", "claude -p acme", `anthropic_api_key: "${{ secrets.MODEL_KEY }}"`, []string{"step|MODEL_KEY|false|high"}},
		{"two references", "claude -p acme", `ANTHROPIC_API_KEY: "${{ secrets.MODEL_KEY }}${{ secrets.NPM_TOKEN }}"`, []string{"step|MODEL_KEY,NPM_TOKEN|false|high"}},
		{"computed reference", "claude -p acme", `ANTHROPIC_API_KEY: "${{ secrets.MODEL_KEY || secrets.NPM_TOKEN }}"`, []string{"step|MODEL_KEY,NPM_TOKEN|false|high"}},
		{"every secret", "claude -p acme", `ANTHROPIC_API_KEY: "${{ toJSON(secrets) }}"`, []string{"step|*|false|high"}},
		{"command without a known variable", "aider --message acme", `OPENAI_API_KEY: "${{ secrets.MODEL_KEY }}"`, []string{"step|MODEL_KEY|false|high"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			step := "      - run: " + tc.run + "\n        env: {" + tc.env + "}\n"
			out := dettest.Run(t, rules.GHASecretExposure{}, ghaSecretsInput(t, "on: push\njobs:\n  agent:\n    steps:\n"+step, nil))
			if len(out.Unassessed) != 0 {
				t.Fatalf("unassessed: %+v", out.Unassessed)
			}
			var got []string
			for _, h := range out.Hits {
				got = append(got, hitSummary(h))
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("hits (-want +got): %s", diff)
			}
		})
	}
	// At job level the credential reaches every step, so it stays a finding.
	source := "on: push\njobs:\n  agent:\n    env: {ANTHROPIC_API_KEY: '${{ secrets.MODEL_KEY }}'}\n    steps:\n      - run: claude -p acme\n"
	out := dettest.Run(t, rules.GHASecretExposure{}, ghaSecretsInput(t, source, nil))
	if len(out.Hits) != 1 || hitSummary(out.Hits[0]) != "job|MODEL_KEY|false|high" {
		t.Fatalf("job level: %+v", out.Hits)
	}
}

func TestGHASecretExposureUnknown(t *testing.T) {
	for _, field := range []string{"agent_steps", "env", "secrets_inherit"} {
		t.Run(field, func(t *testing.T) {
			in := ghaSecretsInput(t, "on: push\njobs:\n  agent:\n    steps:\n      - run: codex exec acme\n", nil)
			nodes := in.Nodes.Nodes()
			for i := range nodes {
				if nodes[i].Kind == "job" {
					for j := range nodes[i].Fields {
						if nodes[i].Fields[j].Key == field {
							nodes[i].Fields[j].Value = model.NewUnknown("input_unparsed", model.Loc{})
						}
					}
				}
			}
			in.Nodes = model.NewIndex(nodes...)
			out := dettest.Run(t, rules.GHASecretExposure{}, in)
			if len(out.Unassessed) != 1 {
				t.Fatalf("unknown: %+v", out)
			}
		})
	}
	d := rules.GHASecretExposure{}
	if err := d.CheckParams(map[string]any{"extra": true}, rules.BuiltinLists()); err == nil {
		t.Fatal("accepted unknown params")
	}
}

// TestGHASecretExposureLists: the credential inputs come from DetectInput.Lists;
// a missing list is refused at load and is a detector error at run time.
func TestGHASecretExposureLists(t *testing.T) {
	d := rules.GHASecretExposure{}
	if err := d.CheckParams(nil, rules.BuiltinLists()); err != nil {
		t.Fatalf("built-in lists refused: %v", err)
	}
	if err := d.CheckParams(nil, rules.NewDataLists(nil)); err == nil {
		t.Fatal("accepted lists without gha_agent_credential_inputs")
	}
	source := "on: push\njobs:\n  agent:\n    steps:\n      - uses: anthropics/claude-code-action@v1\n        with: {prompt: '${{ secrets.NPM_TOKEN }}', custom_key: '${{ secrets.MODEL_KEY }}'}\n"
	in := ghaSecretsInput(t, source, nil)
	in.Lists = rules.NewDataLists(nil)
	if _, err := d.Detect(t.Context(), in); err == nil {
		t.Fatal("detected without the credential list")
	}
	in.Lists = rules.NewDataLists(map[string][]string{"gha_agent_credential_inputs": {"custom_key"}})
	out := dettest.Run(t, d, in)
	if len(out.Hits) != 1 || hitSummary(out.Hits[0]) != "step|NPM_TOKEN|false|high" {
		t.Fatalf("list from the input not used: %+v", out.Hits)
	}
}

// TestGHASecretExposureOrphanStep: an agent step whose job matches no job node
// is reported as unassessed, not dropped; a non-agent orphan step is ignored.
func TestGHASecretExposureOrphanStep(t *testing.T) {
	for _, tc := range []struct {
		step    string
		unknown int
	}{
		{"- uses: anthropics/claude-code-action@v1\n        with: {prompt: '${{ secrets.NPM_TOKEN }}'}", 1},
		{"- run: echo acme", 0},
	} {
		in := ghaSecretsInput(t, "on: push\njobs:\n  agent:\n    steps:\n      "+tc.step+"\n", nil)
		nodes := in.Nodes.Nodes()
		for i := range nodes {
			if nodes[i].Kind != "step" {
				continue
			}
			for j := range nodes[i].Fields {
				if nodes[i].Fields[j].Key == "job" {
					nodes[i].Fields[j].Value = model.NewString("ghost", "", model.Loc{})
				}
			}
		}
		in.Nodes = model.NewIndex(nodes...)
		out := dettest.Run(t, rules.GHASecretExposure{}, in)
		if len(out.Unassessed) != tc.unknown || len(out.Hits) != 0 {
			t.Fatalf("%s: %+v", tc.step, out)
		}
	}
}

func TestGHASecretExposureExclusions(t *testing.T) {
	for _, input := range rules.BuiltinListValues("gha_agent_credential_inputs") {
		t.Run(input, func(t *testing.T) {
			source := "on: push\njobs:\n  agent:\n    steps:\n      - uses: anthropics/claude-code-action@v1\n        with: {" + input + ": '${{ secrets.MODEL_KEY }}'}\n"
			out := dettest.Run(t, rules.GHASecretExposure{}, ghaSecretsInput(t, source, nil))
			if len(out.Hits)+len(out.Unassessed) != 0 {
				t.Fatalf("credential input: %+v", out)
			}
		})
	}
	source := "on: push\njobs:\n  build:\n    env: {TOKEN: '${{ secrets.NPM_TOKEN }}'}\n    steps:\n      - run: echo acme\n"
	out := dettest.Run(t, rules.GHASecretExposure{}, ghaSecretsInput(t, source, nil))
	if len(out.Hits)+len(out.Unassessed) != 0 {
		t.Fatalf("non-agent job: %+v", out)
	}
}

func TestGHASecretExposureUnparsed(t *testing.T) {
	plans, err := rules.LoadPlans(nil, rules.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	var selected []*rules.Plan
	for _, p := range plans {
		if p.Rule.ID == "SCN-608" {
			selected = append(selected, p)
		}
	}
	if len(selected) != 1 {
		t.Fatal("missing SCN-608")
	}
	out := (rules.DetectorRunner{Detectors: rules.BuiltinDetectors(), Lists: rules.BuiltinLists()}).RunUnit(t.Context(), selected, rules.DetectUnit{ID: "acme", Unparsed: []rules.UnparsedFile{{Path: "ci.yml", Kinds: []string{"workflow", "job", "step"}}}})
	want := []rules.Record{{Rule: "SCN-608", Unit: "acme", Path: "ci.yml", Reason: "input_unparsed"}}
	if diff := cmp.Diff(want, out.NotAssessed); diff != "" {
		t.Errorf("not assessed (-want +got): %s", diff)
	}
	if len(out.Hits) != 0 {
		t.Fatal("unparsed workflow produced hits")
	}
}

func TestGHASecretExposureJobIdentity(t *testing.T) {
	source := "on: push\nenv: {TOKEN: '${{ secrets.NPM_TOKEN }}'}\njobs:\n"
	for _, job := range []string{"build", "publish"} {
		source += "  " + job + ":\n    steps:\n      - run: codex exec acme\n"
	}
	in := ghaSecretsInput(t, source, nil)
	out := dettest.Run(t, rules.GHASecretExposure{}, in)
	if len(out.Hits) != 2 {
		t.Fatalf("hits=%d", len(out.Hits))
	}
	var raws []engine.Raw
	for _, h := range out.Hits {
		raws = append(raws, engine.Raw{Hit: rules.Hit{Node: in.Nodes.Nodes()[h.Subject], Detector: &h}})
	}
	built, err := engine.Build(scn608(t), raws)
	if err != nil {
		t.Fatal(err)
	}
	if len(built) != 2 || built[0].ID == built[1].ID {
		t.Fatal("workflow exposures in different jobs share an identity")
	}
}
