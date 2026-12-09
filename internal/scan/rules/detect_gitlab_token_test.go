// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
)

// glExtendsMissing is the record of an agent job whose extends: names a
// template that is not in the resolved files.
var glExtendsMissing = []rules.Unassessed{{Path: glPath, Reason: "rule_skipped", Detail: "a template the job extends is not resolved"}} //nolint:gochecknoglobals // read-only test oracle

// glLineUnread is the record of a job with a script line Scan cannot read.
var glLineUnread = []rules.Unassessed{{Path: glPath, Reason: "rule_skipped", Detail: "a script line of the job cannot be read"}} //nolint:gochecknoglobals // read-only test oracle

// TestGitLabIDTokenCases: an agent job that declares id_tokens: (its own,
// from default: or through extends:) is a hit at the job with exactly the
// catalogue's evidence; a cloud or vault login command in the job is
// recorded; a job without an agent or without an ID token is not; an
// unresolved template, include or line is not assessed, never clean
// (scan-rules-catalogue SCN-627, mirror of SCN-607; FR-2.20).
func TestGitLabIDTokenCases(t *testing.T) {
	t.Parallel()
	keys := []string{"file", "job", "id_tokens", "used_by_secrets", "login_commands", "job_token_scope"}
	runGitLabCases(t, rules.GitLabIDToken{}, "SCN-627", keys, []gitlabCase{
		{
			name: "own ID token",
			file: `review:
  id_tokens:
    AWS_TOKEN: {aud: https://sts.example.com}
  script:
    - claude -p "review"
`,
			want: []string{glPath + `:1 file=.gitlab-ci.yml job=review id_tokens=["AWS_TOKEN"] used_by_secrets=false login_commands=[] job_token_scope=not_assessed`},
		},
		{
			name: "ID token from default: and a vault login before the agent",
			file: `default:
  id_tokens:
    VAULT_ID: {aud: https://vault.example.com}
review:
  script:
    - export VAULT_TOKEN="$(vault write -field=token auth/jwt/login role=ci jwt=$VAULT_ID)"
    - claude -p "review"
`,
			want: []string{glPath + `:4 file=.gitlab-ci.yml job=review id_tokens=["VAULT_ID"] used_by_secrets=false login_commands=["vault write -field=token auth/jwt/login"] job_token_scope=not_assessed`},
		},
		{
			name: "ID token through extends: and cloud logins in two phases",
			file: `.cloud:
  id_tokens:
    GCP_ID: {aud: https://iam.example.com}
  before_script:
    - aws  sts assume-role-with-web-identity --role-arn arn --web-identity-token $GCP_ID
review:
  extends: .cloud
  script:
    - gcloud auth login --cred-file=cred.json && codex exec "fix"
`,
			want: []string{glPath + `:6 file=.gitlab-ci.yml job=review id_tokens=["GCP_ID"] used_by_secrets=false login_commands=["aws sts assume-role-with-web-identity","gcloud auth login"] job_token_scope=not_assessed`},
		},
		{
			name: "secrets: beside the ID token: names not told apart",
			file: `review:
  id_tokens:
    VAULT_ID: {aud: https://vault.example.com}
  secrets:
    DB_PASSWORD:
      vault: db/password@ops
  script:
    - claude -p "review"
`,
			want: []string{glPath + `:1 file=.gitlab-ci.yml job=review id_tokens=not_assessed used_by_secrets=not_assessed login_commands=[] job_token_scope=not_assessed`},
		},
		{
			name: "no ID token, ID token only in a deploy job or an unused template",
			file: `.unused:
  id_tokens:
    X: {aud: https://sts.example.com}
review:
  script:
    - claude -p "review"
deploy:
  id_tokens:
    Y: {aud: https://sts.example.com}
  script:
    - aws sts assume-role-with-web-identity --role-arn arn --web-identity-token $Y
`,
		},
		{
			name:       "agent job extends a missing template: not assessed",
			file:       "review:\n  extends: .missing\n  script:\n    - claude -p \"review\"\n",
			unassessed: glExtendsMissing,
		},
		{
			name:       "unread line in a job without a visible agent call: not assessed",
			file:       "review:\n  id_tokens:\n    X: {aud: https://sts.example.com}\n  script:\n    - !reference [.agent, script]\n",
			unassessed: glLineUnread,
		},
		{
			name:       "remote include: not assessed",
			file:       "include:\n  - remote: https://example.com/ci.yml\nreview:\n  script:\n    - claude -p \"review\"\n",
			unassessed: glNotAssessed,
		},
	})
}

// TestGitLabSecretExposureCases: in an agent job, a secrets: entry and a
// variables: entry (top level or job) that references a variable other than
// a predefined one or the model credential is a hit per level with exactly
// the catalogue's evidence; access-token names set pat_suspected; the model
// credential, predefined variables, a lone ID token and non-agent jobs are
// not hits; an unresolved template or line is not assessed, never clean
// (scan-rules-catalogue SCN-628, mirror of SCN-608; FR-2.20).
func TestGitLabSecretExposureCases(t *testing.T) {
	t.Parallel()
	keys := []string{"file", "job", "level", "secret_names", "pat_suspected", "settings_variables"}
	runGitLabCases(t, rules.GitLabSecretExposure{}, "SCN-628", keys, []gitlabCase{
		{
			name: "top-level and job variables",
			file: `variables:
  NPM_TOKEN: $NPM_PUBLISH_TOKEN
  REGION: eu
review:
  variables:
    TOKEN: $BOT_GITLAB_TOKEN
    MODEL: $ANTHROPIC_API_KEY
    BRANCH: ${CI_DEFAULT_BRANCH}
  script:
    - claude -p "review"
`,
			want: []string{
				glPath + `:4 file=.gitlab-ci.yml job=review level=job secret_names=["BOT_GITLAB_TOKEN"] pat_suspected=true settings_variables=not_assessed`,
				glPath + `:4 file=.gitlab-ci.yml job=review level=top secret_names=["NPM_PUBLISH_TOKEN"] pat_suspected=false settings_variables=not_assessed`,
			},
		},
		{
			name: "secrets: with the ID token that reads them",
			file: `review:
  id_tokens:
    VAULT_ID: {aud: https://vault.example.com}
  secrets:
    DB_PASSWORD:
      vault: db/password@ops
  script:
    - codex exec "fix"
`,
			want: []string{glPath + `:1 file=.gitlab-ci.yml job=review level=secrets secret_names=["DB_PASSWORD","VAULT_ID"] pat_suspected=false settings_variables=not_assessed`},
		},
		{
			name: "PAT as a word, not inside PATH",
			file: `review:
  variables:
    A: $DEPLOY_PATH
    B: "${MY_PAT}"
  script:
    - claude -p "review"
`,
			want: []string{glPath + `:1 file=.gitlab-ci.yml job=review level=job secret_names=["DEPLOY_PATH","MY_PAT"] pat_suspected=true settings_variables=not_assessed`},
		},
		{
			name: "model credential, predefined variables, a lone ID token, a non-agent job",
			file: `variables:
  KEY: $ANTHROPIC_API_KEY
review:
  id_tokens:
    AWS_TOKEN: {aud: https://sts.example.com}
  variables:
    REF: $CI_COMMIT_SHA
    URL: $CI_SERVER_URL/api
  script:
    - claude -p "review"
publish:
  variables:
    TOKEN: $NPM_PUBLISH_TOKEN
  secrets:
    DB_PASSWORD:
      vault: db/password@ops
  script:
    - npm publish
`,
		},
		{
			name:       "agent job extends a missing template: not assessed",
			file:       "review:\n  extends: .missing\n  script:\n    - claude -p \"review\"\n",
			unassessed: glExtendsMissing,
		},
		{
			name:       "unread line in a job without a visible agent call: not assessed",
			file:       "review:\n  variables:\n    T: $DEPLOY_KEY\n  script:\n    - !reference [.agent, script]\n",
			unassessed: glLineUnread,
		},
	})
}
