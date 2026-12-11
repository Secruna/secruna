// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
)

// circleTokenKeys are the Evidence rows of SCN-657 and SCN-658, transcribed
// from the catalogue independently of the rule files and golden findings.
func circleTokenKeys() map[string][]string {
	return map[string][]string{
		"SCN-657": {"contexts", "file", "job", "oidc_uses", "relying_party_condition", "workflow"},
		"SCN-658": {"context_contents", "contexts", "file", "job", "pat_suspected", "project_variables", "secret_names", "ssh_keys", "workflow"},
	}
}

// circleTokenFile is a CircleCI file with one job, review, of the workflow
// ai: its entry is on line 5 and names the contexts, env is its environment
// mapping in flow form, and steps are its steps after checkout.
func circleTokenFile(contexts, env, steps string) string {
	return "version: 2.1\nworkflows:\n  ai:\n    jobs:\n      - review:\n          context: " + contexts +
		"\njobs:\n  review:\n    docker: [{image: \"acme/agent:1\"}]\n    environment: " + env +
		"\n    steps:\n      - checkout\n" + steps
}

// TestCircleCITokenFixtures runs the golden cases of SCN-657 and SCN-658
// and checks the rule files against the catalogue: evidence fields, draft
// status, low confidence, and three cases of each kind.
func TestCircleCITokenFixtures(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.All()
	if err != nil {
		t.Fatal(err)
	}
	selected, err := rules.Select(set, rules.Selection{})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"SCN-657", "SCN-658"} {
		t.Run(id, func(t *testing.T) {
			i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == id })
			if i < 0 {
				t.Fatalf("missing rule %s", id)
			}
			r := set[i]
			if diff := cmp.Diff(circleTokenKeys()[id], slices.Sorted(maps.Keys(r.Report.Evidence))); diff != "" {
				t.Errorf("catalogue evidence: %s", diff)
			}
			active, err := rules.InBuild(r.Release, "scan-0.1")
			if err != nil || active || r.Release != "scan-0.2" || r.Status != "experimental" || r.Confidence != "low" {
				t.Fatalf("unexpected release metadata: %+v; %v", r, err)
			}
			if slices.ContainsFunc(selected.Run, func(r *rules.Rule) bool { return r.ID == id }) {
				t.Fatal("experimental rule selected by default")
			}
			counts := map[string]int{}
			for _, tc := range r.Tests {
				counts[tc.Kind]++
				t.Run(tc.Case, func(t *testing.T) {
					if _, err := ruletest.Verify(t.Context(), set, ruletest.NewCase(rulesDir, r, tc), t.TempDir()); err != nil {
						t.Fatal(err)
					}
				})
			}
			if counts["true_positive"] < 3 || counts["true_negative"] < 3 {
				t.Fatalf("insufficient fixtures: %v", counts)
			}
		})
	}
}

// circleTokenHit runs the detector name over file and returns its only hit,
// or nil when it reports none.
func circleTokenHit(t *testing.T, name, file string) *rules.DetectHit {
	t.Helper()
	out := dettest.Run(t, circleAgentDetector(t, name), circleInput(t, file))
	switch len(out.Hits) {
	case 0:
		return nil
	case 1:
		return &out.Hits[0]
	}
	t.Fatalf("hits: %+v", out.Hits)
	return nil
}

// circleList is the strings of a list evidence value, joined by commas.
func circleList(t *testing.T, h *rules.DetectHit, key string) string {
	t.Helper()
	v, ok := h.Evidence[key]
	if !ok || v.Kind() != model.KindList {
		t.Fatalf("evidence %s is no list: %v", key, v)
	}
	var out []string
	for _, x := range v.Items() {
		s, _ := x.Str()
		out = append(out, s)
	}
	return strings.Join(out, ",")
}

// UNVERIFIED C4, C7: a context on the agent job's entry, and the commands
// that use the token it brings.
func TestCircleCIOIDC(t *testing.T) {
	const agent = "      - run: claude -p review\n"
	for _, tc := range []struct{ name, contexts, steps, wantContexts, wantUses string }{
		{"one context", "acme-ai", agent, "acme-ai", ""},
		{"context list", "[acme-ai, acme-cloud]", agent, "acme-ai,acme-cloud", ""},
		{"oidc get", "acme-ai", agent + "      - run: circleci   run oidc get --claims x\n", "acme-ai", "circleci run oidc get"},
		{"cloud logins", "acme-ai", "      - run: az login --federated-token \"$CIRCLE_OIDC_TOKEN\"\n" + agent + "      - run: vault write auth/jwt/login role=acme\n", "acme-ai", "az login,vault write auth/jwt/login"},
		{"login only named", "acme-ai", agent + "      - run: echo vault-login-is-documented\n", "acme-ai", ""},
		{"no context", "[]", agent + "      - run: vault login\n", "", ""},
		{"null context", "null", agent, "", ""},
		{"no agent", "acme-ai", "      - run: npm test\n", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := circleTokenHit(t, "circleci_oidc", circleTokenFile(tc.contexts, "{}", tc.steps))
			if tc.wantContexts == "" {
				if h != nil {
					t.Fatalf("unexpected hit: %+v", h)
				}
				return
			}
			if h == nil {
				t.Fatal("no hit")
			}
			if diff := cmp.Diff(circleTokenKeys()["SCN-657"], slices.Sorted(maps.Keys(h.Evidence))); diff != "" {
				t.Errorf("evidence keys: %s", diff)
			}
			if got := circleList(t, h, "contexts"); got != tc.wantContexts {
				t.Errorf("contexts = %q, want %q", got, tc.wantContexts)
			}
			if got := circleList(t, h, "oidc_uses"); got != tc.wantUses {
				t.Errorf("oidc_uses = %q, want %q", got, tc.wantUses)
			}
			if got, _ := h.Evidence["relying_party_condition"].Str(); got != "not_assessed" {
				t.Errorf("relying_party_condition = %q", got)
			}
			if h.Location.Path != ccPath || h.Location.Line != 5 {
				t.Errorf("location: %+v, want the job entry on line 5", h.Location)
			}
		})
	}
}

// UNVERIFIED C2, C4, C5, C19: contexts, referenced names and added SSH keys
// of the agent job.
func TestCircleCISecretExposure(t *testing.T) {
	const agent = "      - run: claude -p review\n"
	for _, tc := range []struct {
		name, contexts, env, steps string
		hit                        bool
		names                      string
		ssh, pat                   bool
	}{
		{name: "context only", contexts: "acme-ai", env: "{}", steps: agent, hit: true},
		{name: "run reference", contexts: "[]", env: "{}", steps: agent + "      - run: deploy --token \"$DEPLOY_TOKEN\" --key ${SIGNING_KEY}\n", hit: true, names: "DEPLOY_TOKEN,SIGNING_KEY"},
		{name: "job environment value", contexts: "[]", env: "{NPM_CONFIG_TOKEN: \"${NPM_AUTH}\"}", steps: agent + "      - run: echo \"$NPM_CONFIG_TOKEN\"\n", hit: true, names: "NPM_AUTH"},
		{name: "step environment value", contexts: "[]", env: "{}", steps: "      - run:\n          command: claude -p review\n          environment: {UPSTREAM: \"$SENTRY_DSN\"}\n", hit: true, names: "SENTRY_DSN"},
		{name: "ssh keys", contexts: "[]", env: "{}", steps: "      - add_ssh_keys\n" + agent, hit: true, ssh: true},
		{name: "personal token names", contexts: "[]", env: "{}", steps: agent + "      - run: curl -u \"$CIRCLE_TOKEN:\" https://ci.example.com/api\n", hit: true, names: "CIRCLE_TOKEN", pat: true},
		{name: "pat as a word", contexts: "[]", env: "{}", steps: agent + "      - run: echo \"$ACME_PAT\" \"$PATTERN\"\n", hit: true, names: "ACME_PAT,PATTERN", pat: true},
		{name: "not a token name", contexts: "[]", env: "{}", steps: agent + "      - run: echo \"$PATTERN\"\n", hit: true, names: "PATTERN"},
		{name: "built-in, model and shell names", contexts: "[]", env: "{}", steps: agent + "      - run: echo \"$CIRCLE_SHA1 $CIRCLE_OIDC_TOKEN $CI $HOME $OPENAI_API_KEY\" >> \"$BASH_ENV\"\n"},
		{name: "assigned before use", contexts: "[]", env: "{}", steps: agent + "      - run: |\n          OUT=review.md\n          export MODE=strict\n          cat \"$OUT\" \"$MODE\"\n"},
		{name: "read before use", contexts: "[]", env: "{}", steps: agent + "      - run: |\n          read OUT\n          cat \"$OUT\"\n"},
		{name: "for before use", contexts: "[]", env: "{}", steps: agent + "      - run: |\n          for OUT in review.md; do\n            cat \"$OUT\"\n          done\n"},
		{name: "read in another step", contexts: "[]", env: "{}", steps: "      - run: read OUT\n" + agent + "      - run: cat \"$OUT\"\n", hit: true, names: "OUT"},
		{name: "for source reference", contexts: "[]", env: "{}", steps: agent + "      - run: |\n          for OUT in \"$INPUT\"; do\n            cat \"$OUT\"\n          done\n", hit: true, names: "INPUT"},
		{name: "assigned in another step", contexts: "[]", env: "{}", steps: "      - run: OUT=review.md\n" + agent + "      - run: cat \"$OUT\"\n", hit: true, names: "OUT"},
		{name: "single quotes", contexts: "[]", env: "{}", steps: "      - run: claude -p 'what is $DEPLOY_TOKEN'\n"},
		{name: "no agent", contexts: "acme-ai", env: "{}", steps: "      - add_ssh_keys\n      - run: echo \"$DEPLOY_TOKEN\"\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := circleTokenHit(t, "circleci_secret_exposure", circleTokenFile(tc.contexts, tc.env, tc.steps))
			if !tc.hit {
				if h != nil {
					t.Fatalf("unexpected hit: %+v", h)
				}
				return
			}
			if h == nil {
				t.Fatal("no hit")
			}
			if diff := cmp.Diff(circleTokenKeys()["SCN-658"], slices.Sorted(maps.Keys(h.Evidence))); diff != "" {
				t.Errorf("evidence keys: %s", diff)
			}
			if got := circleList(t, h, "secret_names"); got != tc.names {
				t.Errorf("secret_names = %q, want %q", got, tc.names)
			}
			if got, ok := h.Evidence["ssh_keys"].Bool(); !ok || got != tc.ssh {
				t.Errorf("ssh_keys = %v (%v), want %v", got, ok, tc.ssh)
			}
			if got, ok := h.Evidence["pat_suspected"].Bool(); !ok || got != tc.pat {
				t.Errorf("pat_suspected = %v (%v), want %v", got, ok, tc.pat)
			}
			for _, k := range []string{"project_variables", "context_contents"} {
				if got, _ := h.Evidence[k].Str(); got != "not_assessed" {
					t.Errorf("%s = %q", k, got)
				}
			}
			if h.Location.Path != ccPath || h.Location.Line != 5 {
				t.Errorf("location: %+v, want the job entry on line 5", h.Location)
			}
		})
	}
}

func TestCircleCISecretExecutorEnvironment(t *testing.T) {
	for _, tc := range []struct{ name, env, want string }{
		{"reference", "{UPSTREAM: '$DEPLOY_TOKEN'}", "DEPLOY_TOKEN"},
		{"own name", "{UPSTREAM: review.md}", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := circleTokenFile("[]", "{}", "      - run: claude -p review\n      - run: echo \"$UPSTREAM\"\n")
			file = strings.Replace(file, "    docker: [{image: \"acme/agent:1\"}]", "    executor: runner", 1)
			file += "executors:\n  runner:\n    docker: [{image: 'acme/agent:1'}]\n    environment: " + tc.env + "\n"
			out := dettest.Run(t, circleAgentDetector(t, "circleci_secret_exposure"), circleInput(t, file))
			if len(out.Unassessed) != 0 {
				t.Fatalf("executor not assessed: %+v", out.Unassessed)
			}
			if tc.want == "" {
				if len(out.Hits) != 0 {
					t.Fatalf("executor's own name reported: %+v", out.Hits)
				}
				return
			}
			if len(out.Hits) != 1 {
				t.Fatalf("want one hit, got %d", len(out.Hits))
			}
			if got := circleList(t, &out.Hits[0], "secret_names"); got != tc.want {
				t.Errorf("secret_names = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCircleCITokenRunLimit(t *testing.T) {
	for _, tc := range []struct{ detector, key, want string }{
		{"circleci_oidc", "oidc_uses", "vault login"},
		{"circleci_secret_exposure", "secret_names", "DEPLOY_TOKEN"},
	} {
		for _, oversized := range []bool{false, true} {
			name := "at limit"
			size := rules.MaxMatchInput
			if oversized {
				name, size = "over limit", size+1
			}
			t.Run(tc.detector+"/"+name, func(t *testing.T) {
				const tail = "vault login\necho \"$DEPLOY_TOKEN\"\n"
				run := "#" + strings.Repeat("x", size-len(tail)-2) + "\n" + tail
				steps := "      - run: claude -p review\n      - run: |\n          " + strings.ReplaceAll(strings.TrimSuffix(run, "\n"), "\n", "\n          ") + "\n"
				out := dettest.Run(t, circleAgentDetector(t, tc.detector), circleInput(t, circleTokenFile("acme-ai", "{}", steps)))
				if len(out.Hits) != 1 || (len(out.Unassessed) > 0) != oversized {
					t.Fatalf("hits = %d, unassessed = %+v; oversized = %v", len(out.Hits), out.Unassessed, oversized)
				}
				want := tc.want
				if oversized {
					want = ""
				}
				if got := circleList(t, &out.Hits[0], tc.key); got != want {
					t.Errorf("%s = %q, want %q", tc.key, got, want)
				}
			})
		}
	}
}

// UNVERIFIED C8, C14, C22: configuration that cannot be read is not a
// negative result, and no input is not a clean one.
func TestCircleCITokenUnknown(t *testing.T) {
	for _, name := range []string{"circleci_oidc", "circleci_secret_exposure"} {
		d := circleAgentDetector(t, name)
		for _, file := range []string{
			"version: 2.1\nsetup: true\njobs: {}\n",
			circleTokenFile("acme-ai", "{}", "      - run: << parameters.tool >> -p review\n"),
			circleTokenFile("acme-ai", "{}", "      - run: [claude, -p]\n"),
			circleTokenFile("acme-ai", "{}", "      - missing-command\n"),
			circleTokenFile("acme-ai", "{}", "      - run: claude -p \"unterminated\n"),
			"version: 2.1\norbs: {acme: acme/tools@1}\nworkflows: {ai: {jobs: [{acme/review: {context: acme-ai}}]}}\n",
		} {
			t.Run(name+file, func(t *testing.T) {
				out := dettest.Run(t, d, circleInput(t, file))
				if len(out.Hits) != 0 || len(out.Unassessed) == 0 {
					t.Fatalf("want no hit and a not_assessed record: %+v", out)
				}
			})
		}
		// A visible agent call with a context is reported even when another
		// step cannot be read; the file stays not assessed.
		out := dettest.Run(t, d, circleInput(t, circleTokenFile("acme-ai", "{}", "      - run: claude -p review\n      - missing-command\n")))
		if len(out.Hits) != 1 || len(out.Unassessed) == 0 {
			t.Fatalf("partly read job: %+v", out)
		}
		in := circleInput(t, circleTokenFile("acme-ai", "{}", "      - run: claude -p review\n"))
		in.Nodes = model.NewIndex()
		if out := dettest.Run(t, d, in); len(out.Hits) != 0 || len(out.Unassessed) == 0 {
			t.Fatalf("absent input: %+v", out)
		}
		in.Nodes = model.NewIndex(model.Node{Kind: model.KindCIJob, Fields: []model.Member{{Key: "platform", Value: model.NewString("gitlab-ci", "", model.Loc{})}}})
		if out := dettest.Run(t, d, in); len(out.Hits) != 0 {
			t.Fatalf("other platform: %+v", out)
		}
	}
}
