// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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

// copilotRecord is the record that organisation mode lists for a repository
// unit. The tests state its text here, once, and not through the constant of
// the package: users read it, so a change of it has to fail a test.
func copilotRecord(unit string) schema.NotAssessed {
	return schema.NotAssessed{
		RuleID: "SCN-404", Unit: unit, Reason: "unsupported_in_mode",
		Detail: "MCP configuration of the Copilot cloud agent in the repository settings",
	}
}

// copilotRecords counts the SCN-404 records of the repository settings in a
// result; every other not_assessed record of SCN-404 is an error.
func copilotRecords(t *testing.T, unit string, res github.RepoResult) int {
	t.Helper()

	want, n := copilotRecord(unit), 0

	for _, na := range res.NotAssessed {
		switch {
		case na == want:
			n++
		case na.RuleID == "SCN-404":
			t.Errorf("%s: another not_assessed record of SCN-404: %+v", unit, na)
		}
	}

	return n
}

// TestCopilotAgentConfigurationIsNotAssessed: the MCP configuration that the
// repository settings hold for the Copilot cloud agent has no documented
// read endpoint, so organisation mode cannot see a tools wildcard in it.
// Every scanned repository therefore lists SCN-404 as not assessed with
// reason unsupported_in_mode, once, and never as clean. The scan stages are
// those of the engine with every built-in rule, so a repository whose tree
// holds an agent document that grants all tools has the SCN-404 finding of
// the rule reading it, and one without that document has none. No request is invented
// to look for the configuration: the run sends the known requests only, a
// raw file only for a file of the tree, and all of them to the configured
// API host (FR-2.7, NFR-2.2).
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
		records, findings := copilotRecords(t, o.Unit, o.Result), 0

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
			t.Errorf("repository %s (%s): %d not_assessed records and %d findings of SCN-404 in %s; want 1 and %d",
				o.Repo.Name, o.Status, records, findings, agentPath, wantFindings)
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

// TestCopilotAgentRecordOnOtherHostsAndTrees: the scan stages of the engine
// with every built-in rule keep the record, once per repository, on a GitHub
// Enterprise Server, whose host is in the unit id, and on a truncated tree,
// whose own records stand beside it. The run asks the configured host only.
func TestCopilotAgentRecordOnOtherHostsAndTrees(t *testing.T) {
	t.Parallel()

	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatalf("rules: %v", err)
	}

	for _, tc := range []struct {
		name, apiURL, apiHost, unitHost string
		truncated                       int
	}{
		{"github.com, truncated trees", "", "api.github.com", "github.com", 100},
		{"Enterprise Server, complete trees", "https://ghe.example.com/api/v3", "ghe.example.com", "ghe.example.com", 0},
		{"Enterprise Server, truncated trees", "https://ghe.example.com/api/v3", "ghe.example.com", "ghe.example.com", 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e := setup(t, func(c *ghsim.Config) {
				c.Repos, c.ArchivedPercent, c.ForkPercent, c.TruncatedPercent, c.Files = 6, 0, 0, tc.truncated, catalogue()
			}, nil)

			res, err := e.client(t, func(c *github.Config) { c.APIURL = tc.apiURL }).Scan(t.Context(), github.Options{
				Org: "acme", Pipeline: engine.GitHubPipeline(engine.Options{Rules: all}),
			})
			if err != nil || !res.Complete || len(res.Repos) != 6 {
				t.Fatalf("Scan: %d repositories, complete %v, error %v", len(res.Repos), res.Complete, err)
			}

			for _, o := range res.Repos {
				if want := tc.unitHost + "/acme/" + o.Repo.Name; o.Unit != want {
					t.Errorf("unit id %q, want %q", o.Unit, want)
				}

				truncated := false
				for _, na := range o.Result.NotAssessed {
					truncated = truncated || na.Reason == "tree_truncated"
				}

				if n := copilotRecords(t, o.Unit, o.Result); n != 1 || truncated != (tc.truncated == 100) {
					t.Errorf("%s: %d records of SCN-404, tree_truncated %v; want 1 and %v", o.Unit, n, truncated, tc.truncated == 100)
				}
			}

			for _, s := range e.wire.sent() {
				if s.Host != tc.apiHost {
					t.Errorf("request %s %s%s: not to the configured host", s.Method, s.Host, s.Path)
				}
			}
		})
	}
}

// TestStateWithoutCopilotRecordIsNotResumed: a state file written before
// organisation mode listed the settings of the Copilot cloud agent holds
// results without that record. Such a repository is scanned again, although
// its tree is unchanged: resuming it would show SCN-404 as assessed. The
// other repositories of the file are resumed, and so is every one of them
// once the file holds the record.
func TestStateWithoutCopilotRecordIsNotResumed(t *testing.T) {
	t.Parallel()

	e := setup(t, func(c *ghsim.Config) { c.Repos, c.ArchivedPercent, c.ForkPercent, c.Files = 4, 0, 0, catalogue() }, nil)
	opts := github.Options{Org: "acme", ResumeFile: filepath.Join(t.TempDir(), "state.json"), Version: version, Pipeline: newPipe(t).run}

	scan := func() github.Result {
		res, err := e.client(t, nil).Scan(t.Context(), opts)
		if err != nil || !res.Complete || len(res.Repos) != 4 {
			t.Fatalf("Scan: %d repositories, complete %v, error %v", len(res.Repos), res.Complete, err)
		}

		return res
	}

	old := scan().Repos[1].Repo.Name

	data, err := os.ReadFile(opts.ResumeFile)
	if err != nil {
		t.Fatal(err)
	}

	var state struct {
		Schema string   `json:"schema"`
		Flags  []string `json:"flags"`
		Repos  map[string]struct {
			SHA    string             `json:"sha"`
			Status string             `json:"status"`
			Result *github.RepoResult `json:"result"`
		} `json:"repos"`
	}
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}

	result := state.Repos["acme/"+old].Result
	if result == nil {
		t.Fatalf("the state file holds no result of %s", old)
	}

	kept := []schema.NotAssessed{}

	for _, na := range result.NotAssessed {
		if na.RuleID != "SCN-404" {
			kept = append(kept, na)
		}
	}

	if len(kept) != len(result.NotAssessed)-1 {
		t.Fatalf("%d of %d records are not of SCN-404; want all but one", len(kept), len(result.NotAssessed))
	}

	result.NotAssessed = kept

	if data, err = json.Marshal(state); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(opts.ResumeFile, data, 0o600); err != nil {
		t.Fatal(err)
	}

	for run, again := range []string{old, ""} {
		for _, o := range scan().Repos {
			if n := copilotRecords(t, o.Unit, o.Result); n != 1 || o.Resumed != (o.Repo.Name != again) {
				t.Errorf("rerun %d, %s: %d records of SCN-404, resumed %v; want 1 and %v", run+1, o.Unit, n, o.Resumed, o.Repo.Name != again)
			}
		}
	}
}
