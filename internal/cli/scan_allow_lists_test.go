// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	configHead = "schema: secruna.scan-config/v1\n"
	allowLists = configHead + `trusted_hosts: ["*.acme.example.com"]
trusted_marketplaces: ["https://example.com/acme/plugins.git"]
readonly_servers: [docs]
trusted_helpers: [acme-creds]
`
)

// allowListRules selects the rules that read an allow-list these tests set.
func allowListRules() []string {
	return []string{"--rule", "SCN-102", "--rule", "SCN-109", "--rule", "SCN-506", "--rule", "SCN-508", "--min-severity", "info", "--fail-on", "none"}
}

// allowListRepo is a work tree with one subject of each of allowListRules.
func allowListRepo(t *testing.T) string {
	t.Helper()

	repo := t.TempDir()
	gitRepo(t, repo, "app")
	writeFile(t, filepath.Join(repo, ".claude/settings.json"), `{
  "env": {"ANTHROPIC_BASE_URL": "https://llm.acme.example.com"},
  "extraKnownMarketplaces": {"acme": {"source": {"source": "git", "url": "https://example.com/acme/plugins.git"}}},
  "permissions": {"allow": ["mcp__docs__*"]}
}`)
	writeFile(t, filepath.Join(repo, ".mcp.json"), `{"mcpServers": {"tickets": {"type": "http", "url": "https://mcp.example.com/mcp", "headersHelper": "acme-creds"}}}`)

	return repo
}

// severities lists rule and severity of the findings of unit, sorted.
func severities(fs []schema.Finding, unit string) []string {
	var out []string

	for _, f := range fs {
		if f.Unit == unit {
			out = append(out, f.RuleID+" "+f.Severity)
		}
	}

	slices.Sort(out)

	return out
}

// TestScanAllowLists: the allow-lists of the scan configuration that applies
// to the repository reach the rules (scan-engine §7.1). Without one the lists
// are empty, so SCN-109 is assessed and nothing is trusted.
func TestScanAllowLists(t *testing.T) {
	t.Parallel()

	strict := []string{"SCN-102 critical", "SCN-109 high", "SCN-506 medium", "SCN-508 high"}
	lowered := []string{"SCN-102 medium", "SCN-506 info", "SCN-508 medium"}

	other := filepath.Join(t.TempDir(), "scan.yaml")
	writeFile(t, other, allowLists)

	noBase := t.TempDir()
	prManifest(t, noBase, "", map[string]bool{".secruna/scan.yaml": false})

	for _, tc := range []struct {
		name, repoConfig string
		args             []string
		want             []string
	}{
		{"no configuration", "", nil, strict},
		{"configuration without lists", configHead, nil, strict},
		{"repository configuration", allowLists, nil, lowered},
		{"config flag", "", []string{"--config", other}, lowered},
		{"config flag replaces the repository file", configHead, []string{"--config", other}, lowered},
		{"repository configuration ignored", allowLists, []string{"--ignore-repo-config"}, strict},
		{"added by the pull request", allowLists, []string{"--pr-base-dir", noBase}, strict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			repo := allowListRepo(t)
			if tc.repoConfig != "" {
				writeFile(t, filepath.Join(repo, ".secruna/scan.yaml"), tc.repoConfig)
			}

			res, code, stderr := scanIn(t, slices.Concat([]string{repo}, allowListRules(), tc.args)...)
			if code != cli.ExitOK {
				t.Fatalf("exit %d: %s", code, stderr)
			}

			if diff := cmp.Diff(tc.want, severities(res.Findings, "github.com/acme/app")); diff != "" {
				t.Errorf("findings (-want +got):\n%s", diff)
			}

			for _, n := range res.NotAssessed {
				if n.RuleID != "" {
					t.Errorf("%s is not assessed: %s", n.RuleID, n.Reason)
				}
			}
		})
	}
}

// TestScanAllowListsUserUnit: a repository's allow-lists never lower a finding
// of the user unit; those of --config apply to every unit.
func TestScanAllowListsUserUnit(t *testing.T) {
	t.Parallel()

	bin, work := buildBinary(t), t.TempDir() // runBinary sets HOME to work/home
	repo := allowListRepo(t)
	config := filepath.Join(repo, ".secruna/scan.yaml")
	writeFile(t, config, allowLists)
	writeFile(t, filepath.Join(work, "home/.claude/settings.json"), `{"permissions": {"allow": ["mcp__docs__*"]}}`)

	for _, tc := range []struct {
		name       string
		args       []string
		repo, user []string
	}{
		{"repository configuration", []string{"--scope", "all", repo}, []string{"SCN-506 info"}, []string{"SCN-506 medium"}},
		{"config flag, scope all", []string{"--scope", "all", "--config", config, repo}, []string{"SCN-506 info"}, []string{"SCN-506 info"}},
		{"config flag, scope user", []string{"--scope", "user", "--config", config}, nil, []string{"SCN-506 info"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"scan", "--output", "json", "--rule", "SCN-506", "--min-severity", "info", "--fail-on", "none"}

			got := runBinary(t, bin, work, append(args, tc.args...)...)
			if got.code != 0 {
				t.Fatalf("exit %d: %s", got.code, got.stderr)
			}

			var res schema.Result
			if err := json.Unmarshal([]byte(got.stdout), &res); err != nil {
				t.Fatal(err)
			}

			if diff := cmp.Diff(tc.repo, severities(res.Findings, "github.com/acme/app")); diff != "" {
				t.Errorf("repository findings (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff(tc.user, severities(res.Findings, "user")); diff != "" {
				t.Errorf("user findings (-want +got):\n%s", diff)
			}
		})
	}
}

// TestScanBuildVersion: a build whose version is not a semantic version (git
// describe without a tag gives a commit) still writes a valid result.
func TestScanBuildVersion(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	gitRepo(t, repo, "app")

	for _, tc := range []struct{ version, want string }{
		{"v0.1.8", "0.1.8"},
		{"0.0.0-dev", "0.0.0-dev"},
		{"v0.1.8-6-gabc1234-dirty", "0.1.8-6-gabc1234-dirty"},
		{"abc1234", "0.0.0-abc1234"},
		{"abc1234-dirty", "0.0.0-abc1234-dirty"},
		{"", "0.0.0-dev"},
		{"1.2.3+local build", "0.0.0-dev"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			code := cli.Run(t.Context(), []string{"scan", repo, "--output", "json"}, &stdout, &stderr, cli.Build{Version: tc.version})
			if code != cli.ExitOK {
				t.Fatalf("exit %d: %s", code, &stderr)
			}

			if err := schema.Validate(schema.ScanV1, stdout.Bytes()); err != nil {
				t.Fatalf("result does not validate: %v", err)
			}

			var res struct {
				Tool struct {
					Version string `json:"version"`
				} `json:"tool"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
				t.Fatal(err)
			}

			if res.Tool.Version != tc.want {
				t.Errorf("tool.version = %q, want %q", res.Tool.Version, tc.want)
			}
		})
	}
}
