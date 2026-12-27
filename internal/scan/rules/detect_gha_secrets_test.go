// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"encoding/json"
	"maps"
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

func ghaSecretsInput(t testing.TB, source string, read func(string, int64) ([]byte, error)) rules.DetectInput {
	t.Helper()
	return ghaFilesInput(t, map[string]string{".github/workflows/ci.yml": source}, read)
}

// ghaFilesInput models each workflow of files on its own, as a scan does, in
// path order.
func ghaFilesInput(t testing.TB, files map[string]string, read func(string, int64) ([]byte, error)) rules.DetectInput {
	t.Helper()
	var nodes []model.Node
	for _, path := range slices.Sorted(maps.Keys(files)) {
		p := parse.ModelWorkflowSteps(t.Context(), parse.UnitInput{ID: "local/acme-app"}, parse.FileInput{Path: path, Client: "github-actions", Parsed: true, Data: []byte(files[path])}, parse.StepInput{ReadFile: read})
		if len(p.Unparsed) != 0 {
			t.Fatalf("unparsed fixture %s: %+v", path, p.Unparsed)
		}
		nodes = append(nodes, p.Nodes...)
	}
	return rules.DetectInput{Unit: "local/acme-app", Nodes: model.NewIndex(nodes...), Lists: rules.BuiltinLists()}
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
			entries, err := os.ReadDir(filepath.Join(tree, "dot-github", "workflows"))
			if err != nil {
				t.Fatal(err)
			}
			files := map[string]string{}
			for _, e := range entries {
				path := ".github/workflows/" + e.Name()
				source, err := read(path, 0)
				if err != nil {
					t.Fatal(err)
				}
				files[path] = string(source)
			}
			in := ghaFilesInput(t, files, read)
			out := dettest.Run(t, rules.GHASecretExposure{}, in)
			var unassessed []rules.Unassessed
			if name == "tp-9-malformed" {
				unassessed = []rules.Unassessed{{Path: ".github/workflows/ci.yml", Reason: "input_unparsed"}}
			}
			if diff := cmp.Diff(unassessed, out.Unassessed); diff != "" {
				t.Fatalf("unassessed (-want +got): %s", diff)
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

// TestGHASecretExposureExpressions compares every hit in full: subject,
// location, evidence, confidence and order.
func TestGHASecretExposureExpressions(t *testing.T) {
	for _, tc := range []struct {
		name, field string
		hits        []ghaStepHit // in output order
		unknown     int
	}{
		{"boolean presence", `env: {HAS_TOKEN: "${{ secrets.ACME_TOKEN != '' }}"}`, nil, 0},
		{"boolean absent bracket", `env: {HAS_TOKEN: "${{ secrets['ACME_TOKEN'] == '' }}"}`, nil, 0},
		{"boolean plus exposed value", `env: {TOKEN: "${{ secrets.ACME_TOKEN != '' && secrets.ACME_TOKEN }}"}`, []ghaStepHit{{"env", "ACME_TOKEN", false}}, 0},
		{"separate expressions", `env: {TOKEN: "${{ secrets.ACME_TOKEN != '' }}${{ secrets.NPM_TOKEN }}"}`, []ghaStepHit{{"env", "NPM_TOKEN", false}}, 0},
		{"incomplete comparison", `env: {TOKEN: "${{ secrets.ACME_TOKEN != }}"}`, []ghaStepHit{{"env", "ACME_TOKEN", false}}, 0},
		{"noncredential with", `with: {prompt: "${{ secrets.NPM_TOKEN }}"}`, []ghaStepHit{{"with", "NPM_TOKEN", false}}, 0},
		{"credential env stays exposed", `env: {anthropic_api_key: "${{ secrets.ANTHROPIC_API_KEY }}"}`, []ghaStepHit{{"env", "ANTHROPIC_API_KEY", false}}, 0},
		{"bracket and case", `with: {github_token: "${{ secrets['bot_token'] }}"}`, []ghaStepHit{{"with/github_token", "bot_token", true}}, 0},
		{"personal", `with: {github_token: "${{ secrets.PERSONAL }}"}`, []ghaStepHit{{"with/github_token", "PERSONAL", true}}, 0},
		{"gh token", `with: {github_token: "${{ secrets.GH_TOKEN }}"}`, []ghaStepHit{{"with/github_token", "GH_TOKEN", true}}, 0},
		{"ordinary name", `with: {github_token: "${{ secrets.ACME_TOKEN }}"}`, []ghaStepHit{{"with", "ACME_TOKEN", false}}, 0},
		{"PAT in env", `env: {TOKEN: "${{ secrets.BOT_PAT }}"}`, []ghaStepHit{{"env", "BOT_PAT", false}}, 0},
		{"PAT beside certain exposure", `with: {github_token: "${{ secrets.BOT_PAT }}", prompt: "${{ secrets.NPM_TOKEN }}"}`, []ghaStepHit{{"with", "NPM_TOKEN", false}, {"with/github_token", "BOT_PAT", true}}, 0},
		{"app token", `with: {github_token: "${{ steps.app.outputs.token }}"}`, nil, 0},
		{"quoted text", `with: {prompt: "${{ 'secrets.NPM_TOKEN' }}"}`, nil, 0},
		{"github token input case", `with: {GitHub_Token: "${{ secrets.BOT_PAT }}"}`, []ghaStepHit{{"with/GitHub_Token", "BOT_PAT", true}}, 0},
		{"credential of another action", `with: {openai-api-key: "${{ secrets.OPENAI_API_KEY }}"}`, []ghaStepHit{{"with", "OPENAI_API_KEY", false}}, 0},
		{"step id ending in secrets", `env: {TOKEN: "${{ steps.get-secrets.outputs.token }}"}`, nil, 0},
		{"malformed keeps reference", `env: {TOKEN: "${{ (secrets.NPM_TOKEN }}"}`, []ghaStepHit{{"env", "NPM_TOKEN", false}}, 0},
		{"malformed index", `env: {TOKEN: "${{ secrets[ }}"}`, []ghaStepHit{{"env", "*", false}}, 0},
		{"unbalanced quote", `env: {TOKEN: "${{ secrets.NPM_TOKEN || 'x }}"}`, nil, 1},
		{"reference before a broken one", `env: {TOKEN: "${{ secrets.NPM_TOKEN }}${{ secrets.DEPLOY_KEY"}`, []ghaStepHit{{"env", "NPM_TOKEN", false}}, 1},
		{"several names", `env: {TOKEN: "${{ secrets.NPM_TOKEN || secrets.DEPLOY_KEY }}", AGAIN: "${{ secrets.NPM_TOKEN }}"}`, []ghaStepHit{{"env", "DEPLOY_KEY,NPM_TOKEN", false}}, 0},
		{"whole context", `env: {ALL: "${{ toJSON(secrets) }}"}`, []ghaStepHit{{"env", "*", false}}, 0},
		{"unknown env", `env: "${{ inputs.env }}"`, nil, 1},
		{"broken expression", `env: {TOKEN: "${{ secrets.NPM_TOKEN"}`, nil, 1},
		{"oversized", `env: {TOKEN: "` + strings.Repeat("x", rules.MaxMatchInput+1) + `"}`, nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "on: push\njobs:\n  agent:\n    steps:\n      - uses: anthropics/claude-code-action@v1\n        " + tc.field + "\n"
			in := ghaSecretsInput(t, source, nil)
			out := dettest.Run(t, rules.GHASecretExposure{}, in)
			var unassessed []rules.Unassessed
			if tc.unknown != 0 {
				unassessed = []rules.Unassessed{{Path: ".github/workflows/ci.yml", Reason: "input_unparsed"}}
			}
			if diff := cmp.Diff(unassessed, out.Unassessed); diff != "" {
				t.Errorf("unassessed (-want +got): %s", diff)
			}
			step := slices.IndexFunc(in.Nodes.Nodes(), func(n model.Node) bool { return n.Kind == "step" })
			var want, got []string
			for _, h := range tc.hits {
				want = append(want, h.json(t, step))
			}
			for _, h := range out.Hits {
				got = append(got, hitJSON(t, h))
			}
			if diff := cmp.Diff(want, got); diff != "" {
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
	cases := [][2]string{
		{"anthropic_api_key", "anthropics/claude-code-action"},
		{"claude_code_oauth_token", "anthropics/claude-code-base-action"},
		{"openai-api-key", "OpenAI/codex-action"},
		{"gemini_api_key", "google-github-actions/run-gemini-cli"},
		{"google_api_key", "google-github-actions/run-gemini-cli"},
	}
	var covered []string
	for _, tc := range cases {
		covered = append(covered, tc[0])
	}
	if diff := cmp.Diff(rules.BuiltinListValues("gha_agent_credential_inputs"), covered); diff != "" {
		t.Fatalf("listed inputs without a case (-list +cases): %s", diff)
	}
	for _, tc := range cases {
		input, action := tc[0], tc[1]
		// Input names are case-insensitive.
		for _, name := range []string{input, strings.ToUpper(input)} {
			t.Run(name, func(t *testing.T) {
				source := "on: push\njobs:\n  agent:\n    steps:\n      - uses: " + action + "@v1\n        with: {" + name + ": '${{ secrets.MODEL_KEY }}'}\n"
				out := dettest.Run(t, rules.GHASecretExposure{}, ghaSecretsInput(t, source, nil))
				if len(out.Hits)+len(out.Unassessed) != 0 {
					t.Fatalf("credential input: %+v", out)
				}
			})
		}
		t.Run(input+" of an action without it", func(t *testing.T) {
			source := "on: push\njobs:\n  agent:\n    steps:\n      - uses: actions/ai-inference@v2\n        with: {" + input + ": '${{ secrets.MODEL_KEY }}'}\n"
			out := dettest.Run(t, rules.GHASecretExposure{}, ghaSecretsInput(t, source, nil))
			if len(out.Hits) != 1 || hitSummary(out.Hits[0]) != "step|MODEL_KEY|false|high" || len(out.Unassessed) != 0 {
				t.Fatalf("credential input of another action: %+v", out)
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

// TestGHASecretExposureComposite: the env of a step that calls a local
// composite action reaches the agent step inside it, and is reported once.
func TestGHASecretExposureComposite(t *testing.T) {
	const agent = "    - uses: anthropics/claude-code-action@v1\n"
	workflow := func(env string) string {
		return "on: push\njobs:\n  agent:\n    steps:\n      - run: echo acme\n        env: {OTHER: '${{ secrets.OTHER }}'}\n      - uses: ./review\n        env: " + env + "\n"
	}
	for _, tc := range []struct {
		name, env, steps string
		hits             []string
		unknown          int
	}{
		{"caller env", "{TOKEN: '${{ secrets.NPM_TOKEN }}'}", agent, []string{"step|NPM_TOKEN|false|high"}, 0},
		{"two agent steps", "{TOKEN: '${{ secrets.NPM_TOKEN }}'}", agent + agent, []string{"step|NPM_TOKEN|false|high"}, 0},
		{"env of both", "{TOKEN: '${{ secrets.NPM_TOKEN }}'}", agent + "      env: {A: '${{ secrets.INNER }}'}\n", []string{"step|INNER|false|high", "step|NPM_TOKEN|false|high"}, 0},
		{"no agent step", "{TOKEN: '${{ secrets.NPM_TOKEN }}'}", "    - run: echo acme\n", nil, 0},
		{"unknown caller env", "'${{ inputs.env }}'", agent, nil, 1},
		{"nested local action", "{TOKEN: '${{ secrets.NPM_TOKEN }}'}", "    - uses: ./deeper\n", nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := func(name string, _ int64) ([]byte, error) {
				if name != "review/action.yml" {
					return nil, os.ErrNotExist
				}
				return []byte("runs:\n  using: composite\n  steps:\n" + tc.steps), nil
			}
			out := dettest.Run(t, rules.GHASecretExposure{}, ghaSecretsInput(t, workflow(tc.env), read))
			var got []string
			for _, h := range out.Hits {
				got = append(got, hitSummary(h))
				if h.Location.Pointer != "/jobs/agent/steps/1/env" || h.Location.Line != 8 {
					t.Errorf("location = %+v, want the env of the calling step", h.Location)
				}
			}
			if diff := cmp.Diff(tc.hits, got); diff != "" {
				t.Errorf("hits (-want +got): %s", diff)
			}
			if len(out.Unassessed) != tc.unknown {
				t.Errorf("unassessed: %+v, want %d", out.Unassessed, tc.unknown)
			}
		})
	}
}

// TestGHASecretExposureCompositeCaller: an agent step of a composite action
// whose calling step is not in the model is unassessed.
func TestGHASecretExposureCompositeCaller(t *testing.T) {
	read := func(string, int64) ([]byte, error) {
		return []byte("runs:\n  using: composite\n  steps:\n    - uses: anthropics/claude-code-action@v1\n"), nil
	}
	in := ghaSecretsInput(t, "on: push\njobs:\n  agent:\n    steps:\n      - uses: ./review\n", read)
	all := in.Nodes.Nodes()
	nodes := slices.DeleteFunc(slices.Clone(all), func(n model.Node) bool {
		composite, _ := n.Root().Get("composite")
		return n.Kind == "step" && composite.Kind() != model.KindMap
	})
	in.Nodes = model.NewIndex(nodes...)
	out := dettest.Run(t, rules.GHASecretExposure{}, in)
	if len(all)-len(nodes) != 1 || len(out.Unassessed) != 1 || len(out.Hits) != 0 {
		t.Fatalf("%d of %d nodes: %+v", len(nodes), len(all), out)
	}
}

const (
	ghaCallerSource = "on: push\njobs:\n  call:\n    uses: ./.github/workflows/called.yml\n    secrets: inherit\n"
	ghaCalledSource = "on: workflow_call\nenv: {A: '${{ secrets.NPM_TOKEN }}'}\njobs:\n  review:\n    env: {B: '${{ secrets.DEPLOY_KEY }}'}\n    steps:\n" +
		"      - uses: anthropics/claude-code-action@v1\n        env: {C: '${{ secrets.ACME_TOKEN }}'}\n        with: {github_token: '${{ secrets.BOT_PAT }}'}\n"
)

// ghaCallerInput models a workflow, the local reusable workflow it calls and
// one more, as a scan does: each file of the workflows directory on its own.
func ghaCallerInput(t *testing.T) rules.DetectInput {
	t.Helper()
	files := map[string]string{
		".github/workflows/called.yml": ghaCalledSource,
		".github/workflows/caller.yml": ghaCallerSource,
		".github/workflows/other.yml":  "on: push\nenv: '${{ inputs.env }}'\njobs:\n  agent:\n    steps:\n      - run: codex exec acme\n",
	}
	return ghaFilesInput(t, files, func(name string, _ int64) ([]byte, error) { return []byte(files[name]), nil })
}

// TestGHASecretExposureReusable: the workflow and job env of a local reusable
// workflow are reported in its own file, and at the calling job as part of the
// env of the step, which carries them there; inheritance is reported at the
// calling job (the model has no line for it).
func TestGHASecretExposureReusable(t *testing.T) {
	out := dettest.Run(t, rules.GHASecretExposure{}, ghaCallerInput(t))
	var got []string
	for _, h := range out.Hits {
		got = append(got, filepath.Base(h.Location.Path)+":"+strconv.Itoa(h.Location.Line)+" "+hitSummary(h))
	}
	slices.Sort(got)
	want := []string{
		"called.yml:2 workflow|NPM_TOKEN|false|high",
		"called.yml:5 job|DEPLOY_KEY|false|high",
		"called.yml:8 step|ACME_TOKEN|false|high",
		"called.yml:9 step|BOT_PAT|true|low",
		"caller.yml:0 inherit|*|false|high",
		"caller.yml:4 step|ACME_TOKEN,DEPLOY_KEY,NPM_TOKEN|false|high",
		"caller.yml:4 step|BOT_PAT|true|low",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("hits (-want +got): %s", diff)
	}
	if diff := cmp.Diff([]rules.Unassessed{{Path: ".github/workflows/other.yml", Reason: "input_unparsed"}}, out.Unassessed); diff != "" {
		t.Errorf("unassessed (-want +got): %s", diff)
	}
}

// TestGHASecretExposureOrder: the output does not depend on the order of the
// nodes, not even within one kind, which the shared harness keeps.
func TestGHASecretExposureOrder(t *testing.T) {
	in := ghaCallerInput(t)
	// run returns the output without the subjects, which are node positions;
	// the node each one names is compared instead.
	run := func(nodes []model.Node) string {
		in.Nodes = model.NewIndex(nodes...)
		out, err := rules.GHASecretExposure{}.Detect(t.Context(), in)
		if err != nil {
			t.Fatal(err)
		}
		subjects := make([]model.Node, len(out.Hits))
		for i := range out.Hits {
			subjects[i], out.Hits[i].Subject = nodes[out.Hits[i].Subject], 0
		}
		b, err := json.Marshal([]any{out, subjects})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	nodes := in.Nodes.Nodes()
	want := run(nodes)
	for i := range nodes {
		rotated := slices.Concat(nodes[i:], nodes[:i])
		reversed := slices.Clone(rotated)
		slices.Reverse(reversed)
		for _, order := range [][]model.Node{rotated, reversed} {
			if diff := cmp.Diff(want, run(order)); diff != "" {
				t.Fatalf("output depends on the node order (rotation %d): %s", i, diff)
			}
		}
	}
}
