// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

func TestBitbucketAgentRunnerAndInstall(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, script string
		flags, refs  []string
	}{
		{name: "cursor alias", script: "agent -p a --force", flags: []string{"--force"}},
		{name: "cursor alias yolo", script: "agent -p a --yolo", flags: []string{"--yolo"}},
		{name: "cursor prompt", script: "agent -p 'do not use --force'"},
		{name: "npx", script: "npx -y @openai/codex exec --yolo a", flags: []string{"--yolo"}, refs: []string{"@openai/codex"}},
		{name: "npx pinned", script: "npx @openai/codex@1.2.3 exec a"},
		{name: "npx explicit package", script: "npx --package @openai/codex codex exec a", refs: []string{"@openai/codex"}},
		{name: "npx assigned package", script: "npx --package=@openai/codex codex exec a", refs: []string{"@openai/codex"}},
		{name: "runner registry option", script: "npx --registry https://example.com @openai/codex exec a", refs: []string{"@openai/codex"}},
		{name: "bun x", script: "bun x @google/gemini-cli -p a --yolo", flags: []string{"--yolo"}, refs: []string{"@google/gemini-cli"}},
		{name: "bun x pinned", script: "bun x @google/gemini-cli@1.2.3 -p a"},
		{name: "pnpm dlx", script: "pnpm dlx @anthropic-ai/claude-code -p a --dangerously-skip-permissions", flags: []string{"--dangerously-skip-permissions"}, refs: []string{"@anthropic-ai/claude-code"}},
		{name: "pip range", script: "pip install 'aider-chat>=0.50'\nclaude -p a", refs: []string{"aider-chat"}},
		{name: "pip compatible range", script: "pip install 'aider-chat~=0.50'\nclaude -p a", refs: []string{"aider-chat"}},
		{name: "pip empty version", script: "pip install aider-chat==\nclaude -p a", refs: []string{"aider-chat"}},
		{name: "pip malformed version", script: "pip install aider-chat==1garbage\nclaude -p a", refs: []string{"aider-chat"}},
		{name: "pip exclusions", script: "pip install 'aider-chat>=0.50,!=0.51'\nclaude -p a", refs: []string{"aider-chat"}},
		{name: "pip variable version", script: "pip install aider-chat==$VERSION\nclaude -p a", refs: []string{"aider-chat"}},
		{name: "pip normalized name", script: "pip install 'Aider_Chat[extra]>=0.50'\nclaude -p a", refs: []string{"aider-chat"}},
		{name: "pip pinned", script: "pip install aider-chat==0.50\nclaude -p a"},
		{name: "pip prerelease pinned", script: "pip install aider-chat==0.50rc1\nclaude -p a"},
		{name: "pip unrelated", script: "pip install 'acme>=1.0'\nclaude -p a"},
		{name: "uvx", script: "uvx aider-chat --message a", refs: []string{"aider-chat"}},
		{name: "uvx pinned", script: "uvx aider-chat==0.50 --message a"},
		{name: "runner argument is not an install", script: "npx acme @openai/codex\nclaude -p a"},
		{name: "wget saved script", script: "wget -O install.sh https://example.com/install.sh && sh install.sh\nclaude -p a", refs: []string{"https://example.com/install.sh"}},
		{name: "curl saved script", script: "curl -o install.sh https://example.com/install.sh && bash ./install.sh\nclaude -p a", refs: []string{"https://example.com/install.sh"}},
		{name: "different local script", script: "wget -O other.sh https://example.com/install.sh && sh local.sh\nclaude -p a"},
		{name: "download without execution", script: "wget -O install.sh https://example.com/install.sh\nclaude -p a"},
		{name: "pipe into command string", script: "curl https://example.com/data | sh -c 'echo ok'\nclaude -p a"},
		{name: "pipe into local script", script: "curl https://example.com/data | sh local.sh\nclaude -p a"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			file := "image: node@sha256:" + strings.Repeat("ab", 32) + "\npipelines:\n  default:\n    - step:\n        script:\n          - |\n            " + strings.ReplaceAll(tc.script, "\n", "\n            ") + "\n"
			in := fetchInput(t, file)
			for _, dc := range []struct {
				d    rules.Detector
				key  string
				want []string
			}{{rules.BitbucketBypass{}, "flag", tc.flags}, {rules.BitbucketUnpinned{}, "reference", tc.refs}} {
				out := dettest.Run(t, dc.d, in)
				var got []string
				for _, h := range out.Hits {
					v, _ := h.Evidence[dc.key].Str()
					got = append(got, v)
					if h.Location.Path != bbPath || h.Location.Line != 6 {
						t.Errorf("unexpected location: %+v", h.Location)
					}
				}
				if diff := cmp.Diff(dc.want, got); diff != "" {
					t.Errorf("%s (-want +got):\n%s", dc.d.Name(), diff)
				}
				if len(out.Unassessed) != 0 {
					t.Errorf("unexpected unassessed: %+v", out.Unassessed)
				}
			}
		})
	}
}
