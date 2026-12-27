// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

// TestBitbucketEvidenceIsTheCatalogueEntry checks the Evidence rows of
// SCN-647 and SCN-648 against both detector output and rule declarations.
// The key lists below are transcribed from the catalogue, independently
// of the rule YAML and golden findings. Fields unavailable in the file
// must remain not_assessed.
func TestBitbucketEvidenceIsTheCatalogueEntry(t *testing.T) {
	t.Parallel()
	const file = `pipelines:
  default:
    - step:
        name: review
        oidc: true
        deployment: staging
        script:
          - claude -p "review"
          - echo "$DEPLOY_TOKEN"
`
	for _, tc := range []struct {
		id         string
		d          rules.Detector
		keys       []string
		unassessed []string
	}{
		{
			id: "SCN-647", d: rules.BitbucketOIDC{},
			keys:       []string{"file", "pipeline", "step", "deployment", "oidc_uses", "relying_party_condition"},
			unassessed: []string{"relying_party_condition"},
		},
		{
			id: "SCN-648", d: rules.BitbucketSecretExposure{},
			keys:       []string{"file", "pipeline", "step", "deployment", "secret_names", "pat_suspected", "origin", "repository_variables", "secured"},
			unassessed: []string{"origin", "repository_variables", "secured"},
		},
	} {
		t.Run(tc.id, func(t *testing.T) {
			t.Parallel()
			in := fetchInput(t, file)
			in.Rule.ID = tc.id
			out := dettest.Run(t, tc.d, in)
			if len(out.Hits) != 1 || len(out.Unassessed) != 0 {
				t.Fatalf("Detect = %+v; want one hit and no unassessed records", out)
			}
			hit := out.Hits[0]
			if diff := cmp.Diff(rules.Location{Path: bbPath, Line: 3}, hit.Location); diff != "" {
				t.Errorf("location (-want +got):\n%s", diff)
			}
			want := slices.Sorted(slices.Values(tc.keys))
			if diff := cmp.Diff(want, slices.Sorted(maps.Keys(hit.Evidence))); diff != "" {
				t.Errorf("hit evidence keys (-want +got):\n%s", diff)
			}
			for _, key := range tc.unassessed {
				if got, ok := hit.Evidence[key].Str(); !ok || got != "not_assessed" {
					t.Errorf("evidence %s = %v; want not_assessed", key, hit.Evidence[key])
				}
			}
			data, err := os.ReadFile("../../../rules/" + tc.id + ".yaml")
			if err != nil {
				t.Fatal(err)
			}
			r, err := rules.Parse(data)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(want, slices.Sorted(maps.Keys(r.Report.Evidence))); diff != "" {
				t.Errorf("rule evidence keys (-want +got):\n%s", diff)
			}
		})
	}
}

// TestBitbucketTokenDetectorCases: the agent-step detectors of SCN-647 (the
// step holds an OIDC token, with the login commands that SCN-627 shares and
// the pipes that take a role) and SCN-648 (deployment variables and the
// names a step references beyond the defaults, the model credential, shell
// names and names it assigns, with the access-token heuristic) on Bitbucket
// Pipelines, with the cases where the file cannot be judged
// (scan-rules-catalogue §4.9.3; FR-2.20).
func TestBitbucketTokenDetectorCases(t *testing.T) {
	t.Parallel()
	const head = "pipelines:\n  default:\n    - step:\n        name: s\n"
	const script = "        script:\n"
	const noUses = `bitbucket-pipelines.yml:3 deployment=null oidc_uses=[] relying_party_condition="not_assessed" step="s"`
	secretView := func(pat bool, names string) string {
		return fmt.Sprintf(`bitbucket-pipelines.yml:3 deployment=null origin="not_assessed" pat_suspected=%t repository_variables="not_assessed" secret_names=[%s] secured="not_assessed" step="s"`, pat, names)
	}
	oidc, secrets := rules.BitbucketOIDC{}, rules.BitbucketSecretExposure{}
	cases := []struct {
		name       string
		d          rules.Detector
		file       string
		want       []string
		unassessed []rules.Unassessed
	}{
		{
			name: "647 the login commands of the list shared with GitLab",
			d:    oidc,
			file: head + "        oidc: true\n" + script + `          - vault login -method=oidc
          - vault write auth/jwt/login role=agent jwt="$BITBUCKET_STEP_OIDC_TOKEN"
          - gcloud auth login --cred-file=cred.json
          - az login --federated-token "$BITBUCKET_STEP_OIDC_TOKEN"; az login --federated-token x
          - claude -p "a"
`,
			want: []string{`bitbucket-pipelines.yml:3 deployment=null oidc_uses=["az login","gcloud auth login","vault login","vault write auth/jwt/login"] relying_party_condition="not_assessed" step="s"`},
		},
		{
			name: "647 a pipe with a role variable, a pipe without one, the stage's deployment",
			d:    oidc,
			file: `pipelines:
  default:
    - stage:
        name: deploy
        deployment: staging
        steps:
          - step:
              name: s
              oidc: true
              script:
                - claude -p "a"
                - pipe: acme/notify:1.0.0
                  variables:
                    CHANNEL: builds
                - pipe: acme/cloud-deploy:2.0.0
                  variables:
                    CLOUD_ROLE: deployer
`,
			want: []string{`bitbucket-pipelines.yml:7 deployment="staging" oidc_uses=["acme/cloud-deploy:2.0.0"] relying_party_condition="not_assessed" step="s"`},
		},
		{
			name: "647 oidc false, and oidc true in a step without an agent call",
			d:    oidc,
			file: head + "        oidc: false\n" + script + "          - claude -p \"a\"\n" +
				"    - step:\n        oidc: true\n" + script + "          - vault login -method=oidc\n",
		},
		{
			name:       "647 an oidc value that is no boolean",
			d:          oidc,
			file:       head + "        oidc: yes please\n" + script + "          - claude -p \"a\"\n",
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "input_unparsed", Detail: "the oidc value of the agent step cannot be read"}},
		},
		{
			name:       "647 unparsed line in a step",
			d:          oidc,
			file:       head + script + "          - {weird: value}\n          - claude -p \"a\"\n",
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "input_unparsed", Detail: "a script line of the step cannot be judged"}},
		},
		{
			name:       "647 a redacted line may hide a login command",
			d:          oidc,
			file:       head + "        oidc: true\n" + script + "          - TOKEN=$(gcloud auth login --cred-file=cred.json)\n          - claude -p \"a\"\n",
			want:       []string{noUses},
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "a script line of the agent step is redacted as a secret"}},
		},
		{
			name:       "647 a line above the match limit may hide a login command",
			d:          oidc,
			file:       head + "        oidc: true\n" + script + "          - claude -p \"a\"\n          - echo " + strings.Repeat("a ", rules.MaxMatchInput/2) + "; vault login\n",
			want:       []string{noUses},
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "a script line of the agent step is too long to be judged"}},
		},
		{
			name:       "647 pipe variables that are no map",
			d:          oidc,
			file:       head + "        oidc: true\n" + script + "          - claude -p \"a\"\n          - pipe: acme/deploy:1.0.0\n            variables: [CLOUD_ROLE]\n",
			want:       []string{noUses},
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "a pipe of the agent step or its variables cannot be read"}},
		},
		{
			name:       "647 a pipe that is no string",
			d:          oidc,
			file:       head + "        oidc: true\n" + script + "          - claude -p \"a\"\n          - pipe: [acme/deploy]\n            variables:\n              CLOUD_ROLE: x\n",
			want:       []string{noUses},
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "input_unparsed", Detail: "a pipe of the agent step or its variables cannot be read"}},
		},
		{
			name: "647 a pipe without variables",
			d:    oidc,
			file: head + "        oidc: true\n" + script + "          - claude -p \"a\"\n          - pipe: acme/deploy:1.0.0\n",
			want: []string{noUses},
		},
		{
			name: "648 defaults, model credentials, shell and special names are no secret; PAT words are suspected",
			d:    secrets,
			file: head + script + `          - claude -p "a $1 $@ $? $_ $HOME $PWD $IFS $BITBUCKET_REPO_SLUG $OPENAI_API_KEY $ANTHROPIC_API_KEY"
          - echo "$GH_PAT ${MY_PATH} $NPM_ACCESS_TOKEN"
`,
			want: []string{`bitbucket-pipelines.yml:3 deployment=null origin="not_assessed" pat_suspected=true repository_variables="not_assessed" secret_names=["GH_PAT","MY_PATH","NPM_ACCESS_TOKEN"] secured="not_assessed" step="s"`},
		},
		{
			name: "648 names assigned before use are no secret; after use, or in the other shell, they are",
			d:    secrets,
			file: head + script + `          - A=1; export B=2 && read -r C D < in.txt
          - for E in 1 2; do echo "$A $B $C $D $E"; done
          - echo "$LATER" && export LATER=1
          - export DIR=/tmp
          - claude -p "a"
        after-script:
          - echo "$DIR"
`,
			want: []string{`bitbucket-pipelines.yml:3 deployment=null origin="not_assessed" pat_suspected=false repository_variables="not_assessed" secret_names=["DIR","LATER"] secured="not_assessed" step="s"`},
		},
		{
			name: "648 a deployment alone; a secret in a step without an agent call",
			d:    secrets,
			file: head + "        deployment: test\n" + script + "          - claude -p \"a\"\n" +
				"    - step:\n" + script + "          - echo \"$DEPLOY_TOKEN\"\n",
			want: []string{`bitbucket-pipelines.yml:3 deployment="test" origin="not_assessed" pat_suspected=false repository_variables="not_assessed" secret_names=[] secured="not_assessed" step="s"`},
		},
		{
			name:       "648 a deployment that cannot be read",
			d:          secrets,
			file:       head + "        deployment: [test]\n" + script + "          - claude -p \"a\"\n",
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "input_unparsed", Detail: "the deployment of the agent step cannot be read"}},
		},
		{
			name:       "648 a line that the parser redacts as a secret may hide a reference",
			d:          secrets,
			file:       head + script + "          - TOKEN=$(gcloud auth login --cred-file=cred.json)\n          - claude -p \"a\"\n",
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "a script line of the agent step is redacted as a secret"}},
		},
		{
			name: "648 the variables of a pipe, nested values included",
			d:    secrets,
			file: head + script + `          - export TAG=1
          - claude -p "a"
          - pipe: acme/deploy:1.0.0
            variables:
              KEY: $DEPLOY_KEY
              TAG: "${TAG}-$BITBUCKET_COMMIT"
              EXTRA:
                - name: x
                  value: ${REGISTRY_PAT}
`,
			want: []string{secretView(true, `"DEPLOY_KEY","REGISTRY_PAT"`)},
		},
		{
			name: "648 pipe variables with literals and defaults only, and a pipe without variables",
			d:    secrets,
			file: head + script + "          - claude -p \"a\"\n          - pipe: acme/a:1.0.0\n            variables:\n              REF: $BITBUCKET_COMMIT\n              DEBUG: true\n          - pipe: acme/b:1.0.0\n",
		},
		{
			name:       "648 pipe variables that are no map",
			d:          secrets,
			file:       head + script + "          - claude -p \"a\"\n          - pipe: acme/deploy:1.0.0\n            variables: [KEY]\n",
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "a pipe of the agent step or its variables cannot be read"}},
		},
		{
			name:       "648 a pipe variable that the parser redacts as a secret",
			d:          secrets,
			file:       head + script + "          - claude -p \"a\"\n          - pipe: acme/deploy:1.0.0\n            variables:\n              RUN: TOKEN=$(gcloud auth login --cred-file=cred.json)\n",
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "a pipe of the agent step or its variables cannot be read"}},
		},
		{
			name: "648 a prefix assignment sets the name for its own command only, after the shell expanded it",
			d:    secrets,
			file: head + script + `          - ONE=1 make "$ONE"
          - TWO=2 make
          - claude -p "$TWO"
`,
			want: []string{secretView(false, `"ONE","TWO"`)},
		},
		{
			name: "648 export or readonly without a value assigns nothing",
			d:    secrets,
			file: head + script + `          - export DEPLOY_KEY OWN=1; readonly SIGN_KEY
          - claude -p "$DEPLOY_KEY $OWN $SIGN_KEY"
`,
			want: []string{secretView(false, `"DEPLOY_KEY","SIGN_KEY"`)},
		},
		{
			name: "648 assignments behind a shell keyword",
			d:    secrets,
			file: head + script + `          - while IFS= read -r LINE; do ITEM=$LINE; echo "$ITEM"; done < in.txt
          - if true; then export MODE=a; else MODE=b; fi
          - claude -p "$MODE"
`,
		},
		{
			name: "648 an assignment in a subshell or a command substitution does not leave it",
			d:    secrets,
			file: head + script + `          - (SUB=1; true); echo "$(CMD=1; true)"
          - claude -p "$SUB $CMD"
`,
			want: []string{secretView(false, `"CMD","SUB"`)},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := fetchInput(t, tc.file)
			out := dettest.Run(t, tc.d, in)
			var got []string
			for _, h := range out.Hits {
				got = append(got, agentView(h))
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("hits (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.unassessed, out.Unassessed); diff != "" {
				t.Errorf("unassessed (-want +got):\n%s", diff)
			}
		})
	}
}

// TestBitbucketTokenDetectorParams: both detectors refuse params other than
// a known agent_clis list.
func TestBitbucketTokenDetectorParams(t *testing.T) {
	t.Parallel()
	lists := rules.NewDataLists(map[string][]string{"gha_agent_clis": {"claude -p"}})
	for _, d := range []rules.Detector{rules.BitbucketOIDC{}, rules.BitbucketSecretExposure{}} {
		if err := d.CheckParams(map[string]any{"agent_clis": "gha_agent_clis"}, lists); err != nil {
			t.Errorf("%s: valid params refused: %v", d.Name(), err)
		}
		for _, p := range []map[string]any{{}, {"agent_clis": "missing"}, {"agent_clis": "gha_agent_clis", "x": 1}} {
			if err := d.CheckParams(p, lists); err == nil {
				t.Errorf("%s: params %v accepted", d.Name(), p)
			}
		}
	}
}
