// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github_test

import (
	"context"
	"regexp"
	"testing"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/github"
	"github.com/secruna/secruna/internal/scan/github/ghsim"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// knownRequests are the requests organisation mode sends: the repository
// listing, a tree, a blob batch, a raw file and the workflow permissions.
// The third group is the path of a raw file; it is checked against the files
// of the tree apart.
var knownRequests = regexp.MustCompile(`^(GET /orgs/acme/repos|POST /graphql|GET /repos/acme/[^/]+/(git/trees/[^/]+|contents/(.+)|actions/permissions/workflow))$`)

// TestCopilotAgentConfigurationIsNotAssessed: the MCP configuration that the
// repository settings hold for the Copilot cloud agent has no documented
// read endpoint, so organisation mode cannot see a tools wildcard in it.
// Every scanned repository therefore lists SCN-404 as not assessed with
// reason unsupported_in_mode, once, and never as clean. The scan stages are
// those of the engine with every built-in rule, so a repository whose tree
// holds an agent document that grants all tools has the SCN-404 finding of
// the rule reading it, and one without that document has none. No request is invented to look for the
// configuration: the run sends the known requests only, a raw file only for
// a file of the tree, and all of them to the configured API host (FR-2.7,
// NFR-2.2).
func TestCopilotAgentConfigurationIsNotAssessed(t *testing.T) {
	t.Parallel()

	const agentPath = ".github/agents/acme.agent.md"

	files := append(catalogue(), ghsim.File{Path: agentPath, Content: []byte("---\ntools: [\"*\"]\n---\n")})
	e := setup(t, func(c *ghsim.Config) { c.Repos, c.Files = 10, files }, nil)

	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatalf("rules: %v", err)
	}

	// The walk of the test notes which trees hold the agent document (the
	// simulator plants each file in about half of them); the scan stages of
	// the engine then assess the same unit.
	walk, stages := newPipe(t), engine.GitHubPipeline(engine.Options{Rules: all})

	res, err := e.client(t, nil).Scan(t.Context(), github.Options{
		Org: "acme", Settings: true,
		Pipeline: func(ctx context.Context, u github.Unit) (github.RepoResult, error) {
			if _, err := walk.run(ctx, u); err != nil {
				return github.RepoResult{}, err
			}

			return stages(ctx, u)
		},
	})
	if err != nil || !res.Complete || len(res.Repos) < 5 {
		t.Fatalf("Scan: %d repositories, complete %v, error %v", len(res.Repos), res.Complete, err)
	}

	holds := map[string]bool{}

	for _, s := range walk.seen {
		for _, f := range s.walk.Files {
			if f.Path == agentPath && f.Content != nil {
				holds[s.unit.ID] = true
			}
		}
	}

	if len(holds) == 0 || len(holds) == len(res.Repos) {
		t.Fatalf("%d of %d trees hold %s: the run cannot tell a finding of the rule from one of every repository", len(holds), len(res.Repos), agentPath)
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
			if f.RuleID == "SCN-404" && f.Location.Path == agentPath {
				findings++
			}
		}

		wantFindings := 0
		if holds[o.Unit] {
			wantFindings = 1
		}

		if records != 1 || findings != wantFindings {
			t.Errorf("repository %s (%s): %d not_assessed records %+v and %d findings of SCN-404 in %s; want 1 and %d",
				o.Repo.Name, o.Status, records, want, findings, agentPath, wantFindings)
		}
	}

	known := map[string]bool{}
	for _, f := range files {
		known[f.Path] = true
	}

	e.wire.mu.Lock()
	defer e.wire.mu.Unlock()

	if len(e.wire.reqs) < 2*len(res.Repos) {
		t.Fatalf("%d requests for %d repositories: the request log proves nothing", len(e.wire.reqs), len(res.Repos))
	}

	for _, s := range e.wire.reqs {
		m := knownRequests.FindStringSubmatch(s.Method + " " + s.Path)
		if s.Host != "api.github.com" || m == nil || (m[3] != "" && !known[m[3]]) {
			t.Errorf("request %s %s%s: not a request of organisation mode to the configured host", s.Method, s.Host, s.Path)
		}
	}
}
