// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

// TestBitbucketSecretCustomVariables distinguishes unreadable declarations
// from an empty set of custom variables, even when deployment is known.
func TestBitbucketSecretCustomVariables(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, declarations string
		unknown, secret    bool
	}{
		{name: "absent", secret: true},
		{name: "empty", declarations: "[]", secret: true},
		{name: "known name with unknown value", declarations: "[{name: TOPIC}]"},
		{name: "different known name", declarations: "[{name: OTHER}]", secret: true},
		{name: "scalar", declarations: "TOPIC", unknown: true},
		{name: "mapping", declarations: "{name: TOPIC}", unknown: true},
		{name: "scalar item", declarations: "[TOPIC]", unknown: true},
		{name: "missing name", declarations: "[{default: example}]", unknown: true},
		{name: "unreadable name", declarations: "[{name: [TOPIC]}]", unknown: true},
		{name: "partially readable", declarations: "[{name: OTHER}, 3]", unknown: true},
	} {
		for _, deployment := range []bool{false, true} {
			for _, pipe := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/deployment=%t/pipe=%t", tc.name, deployment, pipe), func(t *testing.T) {
					t.Parallel()
					file := "pipelines:\n  custom:\n    review:\n"
					if tc.declarations != "" {
						file += "      - variables: " + tc.declarations + "\n"
					}
					line := strings.Count(file, "\n") + 1
					file += "      - step:\n          name: review\n"
					dep := "null"
					if deployment {
						file += "          deployment: staging\n"
						dep = `"staging"`
					}
					file += "          script:\n"
					if pipe {
						file += "            - claude -p review\n            - pipe: acme/notify:1.0.0\n              variables:\n                TEXT: $TOPIC\n"
					} else {
						file += "            - claude -p \"$TOPIC\"\n"
					}
					in := fetchInput(t, file)
					in.Rule.ID = "SCN-648"
					out := dettest.Run(t, rules.BitbucketSecretExposure{}, in)
					var want, got []string
					if deployment || tc.secret {
						names := ""
						if tc.secret {
							names = `"TOPIC"`
						}
						want = []string{fmt.Sprintf(`bitbucket-pipelines.yml:%d deployment=%s origin="not_assessed" pat_suspected=false repository_variables="not_assessed" secret_names=[%s] secured="not_assessed" step="review"`, line, dep, names)}
					}
					for _, hit := range out.Hits {
						got = append(got, agentView(hit))
					}
					if diff := cmp.Diff(want, got); diff != "" {
						t.Errorf("hits (-want +got):\n%s", diff)
					}
					var unread []rules.Unassessed
					if tc.unknown {
						unread = []rules.Unassessed{{Path: bbPath, Reason: "input_unparsed", Detail: "the custom-pipeline variable names of the agent step cannot be read"}}
					}
					if diff := cmp.Diff(unread, out.Unassessed); diff != "" {
						t.Errorf("unassessed (-want +got):\n%s", diff)
					}
				})
			}
		}
	}
}
