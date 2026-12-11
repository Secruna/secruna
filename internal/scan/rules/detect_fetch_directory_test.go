// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

// TestFetchTemplateDirectories exercises the shared directory walker through
// each platform's parser and detector. A '<' path cannot establish that the
// fetch and agent use the same directory, even when both spell it identically.
func TestFetchTemplateDirectories(t *testing.T) {
	t.Parallel()
	for _, platform := range []struct {
		name, path, ref, format string
		detector                rules.Detector
		input                   func(*testing.T, string) rules.DetectInput
	}{
		{
			name: "circleci", path: ccPath, ref: "<< pipeline.parameters.pr-ref >>",
			format:   ccHead + "      - run: |\n          %s\n",
			detector: rules.CircleCIUntrustedFetch{}, input: circleInput,
		},
		{
			name: "bitbucket", path: bbPath, ref: "$BRANCH",
			format: `pipelines:
  custom:
    review:
      - variables:
          - name: BRANCH
      - step:
          script:
            - |
              %s
`,
			detector: rules.BitbucketUntrustedFetch{}, input: fetchInput,
		},
		{
			name: "gitlab", path: glPath, ref: "$CI_MERGE_REQUEST_REF_PATH",
			format:   "review:\n  script:\n    - |\n      %s\n",
			detector: rules.GitLabUntrustedFetch{},
			input: func(t *testing.T, file string) rules.DetectInput {
				t.Helper()
				return gitlabInput(t, "SCN-622", file)
			},
		},
	} {
		for _, operation := range []struct{ name, script string }{
			{"cd", `cd 'work<dir' && git fetch origin %s && claude -p review`},
			{"git directory", `git -C 'work<dir' fetch origin %s && cd 'work<dir' && claude -p review`},
			{"clone destination", `git clone --branch %s https://example.com/acme/app.git 'work<dir' && cd 'work<dir' && claude -p review`},
			{"clone inferred directory", `git clone --branch %s 'https://example.com/acme/work<dir.git' && cd 'work<dir' && claude -p review`},
		} {
			t.Run(platform.name+"/"+operation.name, func(t *testing.T) {
				t.Parallel()
				file := fmt.Sprintf(platform.format, fmt.Sprintf(operation.script, platform.ref))
				out := dettest.Run(t, platform.detector, platform.input(t, file))
				if len(out.Hits) != 0 {
					t.Errorf("unexpected hits: %v", out.Hits)
				}
				want := []rules.Unassessed{{Path: platform.path, Reason: "rule_skipped", Detail: "the agent's directory after an untrusted fetch cannot be judged"}}
				if diff := cmp.Diff(want, out.Unassessed); diff != "" {
					t.Errorf("unassessed (-want +got):\n%s", diff)
				}
			})
		}
	}
}
