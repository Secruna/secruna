// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github_test

import (
	"regexp"
	"testing"

	"github.com/secruna/secruna/internal/scan/github"
	"github.com/secruna/secruna/internal/scan/github/ghsim"
	"github.com/secruna/secruna/pkg/schema"
)

// knownRequests are the requests organisation mode sends: the repository
// listing, a tree, a blob batch, a raw file and the workflow permissions.
var knownRequests = regexp.MustCompile(`^(GET /orgs/acme/repos|POST /graphql|GET /repos/acme/[^/]+/(git/trees/[^/]+|contents/.+|actions/permissions/workflow))$`)

// TestCopilotAgentConfigurationIsNotAssessed: the MCP configuration that the
// repository settings hold for the Copilot cloud agent has no documented
// read endpoint, so organisation mode cannot see a tools wildcard in it.
// Every scanned repository therefore lists SCN-404 as not assessed with
// reason unsupported_in_mode, once, and never as clean; the part of the rule
// that reads agent documents of the tree still reports. No request is
// invented to look for the configuration: the run sends the known requests
// only, all of them to the configured API host (FR-2.7, NFR-2.2).
func TestCopilotAgentConfigurationIsNotAssessed(t *testing.T) {
	t.Parallel()

	agent := ghsim.File{Path: ".github/agents/acme.agent.md", Content: []byte("---\ntools: [\"*\"]\n---\n")}
	e := setup(t, func(c *ghsim.Config) { c.Repos, c.Files = 10, append(catalogue(), agent) }, nil)
	p := newPipe(t)
	p.extra = []schema.Finding{{RuleID: "SCN-404"}} // the finding of an agent document

	res, err := e.client(t, nil).Scan(t.Context(), github.Options{Org: "acme", Settings: true, Pipeline: p.run})
	if err != nil || !res.Complete || len(res.Repos) < 5 {
		t.Fatalf("Scan: %d repositories, complete %v, error %v", len(res.Repos), res.Complete, err)
	}

	for _, o := range res.Repos {
		want := schema.NotAssessed{
			RuleID: "SCN-404", Unit: o.Unit, Reason: "unsupported_in_mode",
			Detail: "MCP configuration of the Copilot cloud agent in the repository settings",
		}
		records, findings := 0, 0

		for _, na := range o.Result.NotAssessed {
			switch {
			case na == want:
				records++
			case na.RuleID == "SCN-404":
				t.Errorf("repository %s: another not_assessed record of SCN-404: %+v", o.Repo.Name, na)
			}
		}

		for _, f := range o.Result.Findings {
			if f.RuleID == "SCN-404" {
				findings++
			}
		}

		if records != 1 || findings != 1 {
			t.Errorf("repository %s: %d not_assessed records %+v and %d findings of SCN-404; want 1 and 1",
				o.Repo.Name, records, want, findings)
		}
	}

	e.wire.mu.Lock()
	defer e.wire.mu.Unlock()

	if len(e.wire.reqs) < 2*len(res.Repos) {
		t.Fatalf("%d requests for %d repositories: the request log proves nothing", len(e.wire.reqs), len(res.Repos))
	}

	for _, s := range e.wire.reqs {
		if s.Host != "api.github.com" || !knownRequests.MatchString(s.Method+" "+s.Path) {
			t.Errorf("request %s %s%s: not a request of organisation mode to the configured host", s.Method, s.Host, s.Path)
		}
	}
}
