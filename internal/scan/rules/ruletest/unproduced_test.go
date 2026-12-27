// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
)

// TestModelUnitUnproducedKind: a file that was read is unparsed for the kinds
// of its row that no producer of the harness reads from it, so that a rule
// over such a kind is not assessed there, whatever nodes other files supply.
func TestModelUnitUnproducedKind(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, client string
		kinds        []string
		want         []string // the kinds recorded as unparsed
	}{
		{"every kind produced", parse.ClientClaudeCode, []string{parse.KindFile, parse.KindMCPServer, parse.KindCommand}, nil},
		{"unknown kind", parse.ClientClaudeCode, []string{parse.KindFile, parse.KindMCPServer, "future_kind"}, []string{"future_kind"}},
		{"pipeline kind of a client without pipeline parser", parse.ClientClaudeCode, []string{parse.KindFile, model.KindCIJob}, []string{model.KindCIJob}},
		{"job without its workflow", parse.ClientClaudeCode, []string{parse.KindFile, parse.KindJob}, []string{parse.KindJob}},
	} {
		c := candidate{path: ".mcp.json", row: discover.Row{Client: tc.client, Nodes: tc.kinds}}
		c.Content = []byte(`{"mcpServers":{}}`)
		c.Pattern = discover.Pattern{Client: tc.client, Scope: discover.FindingProject, Path: c.path, Format: "json"}
		ui := parse.UnitInput{ID: "local/acme-app", Kind: "repository", OS: "linux", Mode: "local"}
		u := modelUnit(t.Context(), ui, []candidate{c}, "", parse.TrustEnv{Home: fixtureHome})
		var want []rules.UnparsedFile
		if tc.want != nil {
			want = []rules.UnparsedFile{{Path: c.path, Kinds: tc.want}}
		}
		if diff := cmp.Diff(want, u.Unparsed); diff != "" {
			t.Errorf("%s: unparsed files (-want +got):\n%s", tc.name, diff)
		}
	}
}

// TestDiscoveredKindsProduced: the harness produces a node of every kind that
// a discovery row names, of each pipeline client for the pipeline kinds, and
// records no file of the tree as unparsed. A new kind in the table fails here
// until the harness runs its producer.
func TestDiscoveredKindsProduced(t *testing.T) {
	t.Parallel()
	work := t.TempDir()
	root := filepath.Join(work, unitDir)
	for name, data := range map[string]string{
		"acme-app/.claude/settings.json":    `{"permissions":{"allow":["Bash(ls:*)"]},"hooks":{"Stop":[{"hooks":[{"type":"command","command":"echo done"}]}]}}`,
		"acme-app/.claude/agents/review.md": "---\nname: review\ndescription: Reviews.\n---\nReview the change.\n",
		"acme-app/.mcp.json":                `{"mcpServers":{"acme":{"url":"https://mcp.example.com/mcp"}}}`,
		"acme-app/.env":                     "LOG_LEVEL=debug\n",
		"acme-app/.github/workflows/ci.yml": "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n",
		"acme-app/azure-pipelines.yml":      "jobs:\n  - job: build\n    steps:\n      - script: echo hi\n",
		"acme-app/bitbucket-pipelines.yml":  "pipelines:\n  default:\n    - step:\n        script:\n          - echo hi\n",
		"acme-app/.gitlab-ci.yml":           "build:\n  script:\n    - echo hi\n",
		"acme-app/.circleci/config.yml":     "version: 2.1\njobs:\n  build:\n    docker:\n      - image: cimg/base:stable\n    steps:\n      - run: echo hi\nworkflows:\n  main:\n    jobs:\n      - build\n",
		"home/.claude.json":                 `{"projects":{"/home/alice/src/app-a":{"hasTrustDialogAccepted":true}}}`,
	} {
		if err := writeFile(filepath.Join(work, filepath.FromSlash(name)), []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	// The env_entry producer reads tracked .env files only, so the index tracks every file of the unit.
	gitDir := t.TempDir()
	index := "tracked: [.claude/settings.json, .claude/agents/review.md, .mcp.json, .env, .github/workflows/ci.yml, azure-pipelines.yml, bitbucket-pipelines.yml, .gitlab-ci.yml, .circleci/config.yml]\n"
	if err := writeFile(filepath.Join(gitDir, "tree.git-index.yaml"), []byte(index)); err != nil {
		t.Fatal(err)
	}
	if err := writeGit(gitDir, root); err != nil {
		t.Fatal(err)
	}
	units, err := scanUnits(t.Context(), work, caseConfig{Scope: "all"})
	if err != nil {
		t.Fatal(err)
	}
	// key keeps the client of a pipeline kind only: each has its own parser.
	key := func(client, kind string) string {
		if strings.HasPrefix(kind, "ci_") {
			return client + " " + kind
		}
		return kind
	}
	got := map[string]bool{}
	for _, cu := range units {
		if len(cu.unit.Unparsed) > 0 {
			t.Errorf("unit %s: unparsed files %v, want none", cu.unit.ID, cu.unit.Unparsed)
		}
		for _, n := range cu.unit.Nodes {
			got[key(n.Client, n.Kind)] = true
		}
	}
	rows := slices.Concat(discover.Table(), discover.CIAzureRows(), discover.BitbucketCIRows(), discover.GitLabCIRows(), discover.CircleCIRows())
	for _, r := range rows {
		for _, kind := range r.Nodes {
			if k := key(r.Client, kind); !got[k] {
				t.Errorf("no %s node, which the row %s of %s names", k, r.Path.Linux, r.Client)
				got[k] = true // one report per kind
			}
		}
	}
}
