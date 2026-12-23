// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

// agentView is the part of a hit of bitbucket_bypass or bitbucket_unpinned
// the tests compare: the location and the evidence, each value as JSON.
func agentView(h rules.DetectHit) string {
	keys := make([]string, 0, len(h.Evidence))
	for k := range h.Evidence {
		if k != "file" && k != "pipeline" {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "%s:%d", h.Location.Path, h.Location.Line)
	for _, k := range keys {
		j, _ := h.Evidence[k].MarshalJSON()
		fmt.Fprintf(&b, " %s=%s", k, j)
	}
	return b.String()
}

// TestBitbucketAgentDetectorCases: the agent-step detectors of SCN-645
// (permission checks disabled, the flag list of SCN-605) and SCN-646 (image,
// pipe or install not pinned, the grading of SCN-606) on Bitbucket
// Pipelines, with the cases where the file cannot be judged
// (scan-rules-catalogue §4.9.3; FR-2.20).
func TestBitbucketAgentDetectorCases(t *testing.T) {
	t.Parallel()
	const head = "pipelines:\n  default:\n    - step:\n        name: s\n"
	const script = "        script:\n"
	bypass, unpinned := rules.BitbucketBypass{}, rules.BitbucketUnpinned{}
	digest := "node@sha256:" + strings.Repeat("ab", 32)
	cases := []struct {
		name       string
		d          rules.Detector
		file       string
		want       []string
		unassessed []rules.Unassessed
	}{
		{
			name: "645 every flag of the list on its CLI",
			d:    bypass,
			file: head + script + `          - claude --dangerously-skip-permissions -p "a"
          - claude -p "a" --permission-mode=bypassPermissions
          - claude -p "a" --allowed-tools "Bash(*)"
          - codex exec --dangerously-bypass-approvals-and-sandbox "a"
          - codex exec --sandbox danger-full-access "a"
          - gemini --yolo -p "a"
          - cursor-agent -p "a" --force
          - gemini -p "a" -y
          - q chat --trust-all-tools "a"
          - codex exec -s danger-full-access "a"
          - codex exec -c sandbox_mode=danger-full-access "a"
          - codex exec --config sandbox_mode=danger-full-access "a"
          - gemini -p "a" --approval-mode yolo
`,
			want: []string{
				`bitbucket-pipelines.yml:6 deployment=null flag="--dangerously-skip-permissions" oidc=false repository_variables="not_assessed" runs_on=[] step="s"`,
				`bitbucket-pipelines.yml:7 deployment=null flag="--permission-mode=bypassPermissions" oidc=false repository_variables="not_assessed" runs_on=[] step="s"`,
				`bitbucket-pipelines.yml:8 deployment=null flag="--allowed-tools Bash(*)" oidc=false repository_variables="not_assessed" runs_on=[] step="s"`,
				`bitbucket-pipelines.yml:9 deployment=null flag="--dangerously-bypass-approvals-and-sandbox" oidc=false repository_variables="not_assessed" runs_on=[] step="s"`,
				`bitbucket-pipelines.yml:10 deployment=null flag="--sandbox danger-full-access" oidc=false repository_variables="not_assessed" runs_on=[] step="s"`,
				`bitbucket-pipelines.yml:11 deployment=null flag="--yolo" oidc=false repository_variables="not_assessed" runs_on=[] step="s"`,
				`bitbucket-pipelines.yml:12 deployment=null flag="--force" oidc=false repository_variables="not_assessed" runs_on=[] step="s"`,
				`bitbucket-pipelines.yml:13 deployment=null flag="-y" oidc=false repository_variables="not_assessed" runs_on=[] step="s"`,
				`bitbucket-pipelines.yml:14 deployment=null flag="--trust-all-tools" oidc=false repository_variables="not_assessed" runs_on=[] step="s"`,
				`bitbucket-pipelines.yml:15 deployment=null flag="-s danger-full-access" oidc=false repository_variables="not_assessed" runs_on=[] step="s"`,
				`bitbucket-pipelines.yml:16 deployment=null flag="-c sandbox_mode=danger-full-access" oidc=false repository_variables="not_assessed" runs_on=[] step="s"`,
				`bitbucket-pipelines.yml:17 deployment=null flag="--config sandbox_mode=danger-full-access" oidc=false repository_variables="not_assessed" runs_on=[] step="s"`,
				`bitbucket-pipelines.yml:18 deployment=null flag="--approval-mode yolo" oidc=false repository_variables="not_assessed" runs_on=[] step="s"`,
			},
		},
		{
			name: "645 after-script, single runner label and an unknown oidc value",
			d:    bypass,
			file: head + "        oidc: maybe\n        runs-on: self.hosted\n" + script + "          - echo build\n        after-script:\n          - codex exec --yolo \"a\"\n",
			want: []string{`bitbucket-pipelines.yml:10 deployment=null flag="--yolo" oidc="not_assessed" repository_variables="not_assessed" runs_on=["self.hosted"] step="s"`},
		},
		{
			name: "645 bypass flag of a CLI in a step without an agent call",
			d:    bypass,
			file: head + script + "          - claude --dangerously-skip-permissions\n",
		},
		{
			name: "645 allow-list with Bash among other tools is not bare Bash",
			d:    bypass,
			file: head + script + "          - claude -p \"a\" --allowedTools \"Bash(npm test),Read\"\n",
		},
		{
			name:       "645 unparsed line in a step",
			d:          bypass,
			file:       head + script + "          - {weird: value}\n          - claude -p \"a\"\n",
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "input_unparsed", Detail: "a script line of the step cannot be judged"}},
		},
		{
			name: "646 step image overrides the top-level image",
			d:    unpinned,
			file: "image: node:20\n" + head + "        image: " + digest + "\n" + script + "          - claude -p \"a\"\n",
		},
		{
			name: "646 latest and an image mapping",
			d:    unpinned,
			file: head + "        image:\n          name: acme/agent:latest\n" + script + "          - claude -p \"a\"\n",
			want: []string{`bitbucket-pipelines.yml:3 kind="image" ref_kind="none" reference="acme/agent:latest" step="s"`},
		},
		{
			name: "646 installs: global npm without and with a version, pip, a script with a version",
			d:    unpinned,
			file: head + "        image: " + digest + "\n" + script + `          - npm i -g @openai/codex @google/gemini-cli@0.1.5
          - pip install aider-chat
          - wget -qO- https://example.com/install.sh | sh -s 2.0.1
          - codex exec "a"
`,
			want: []string{
				`bitbucket-pipelines.yml:7 kind="install" ref_kind="none" reference="@openai/codex" step="s"`,
				`bitbucket-pipelines.yml:8 kind="install" ref_kind="none" reference="aider-chat" step="s"`,
			},
		},
		{
			name: "646 step image by variable, agent call after an assignment",
			d:    unpinned,
			file: head + "        image: $AGENT_IMAGE\n" + script + "          - A=1 B_2=x claude -p \"a\"\n",
			want: []string{`bitbucket-pipelines.yml:3 kind="image" ref_kind="variable" reference="$AGENT_IMAGE" step="s"`},
		},
		{
			name: "645 flag after an assignment, not after a word with a bad name",
			d:    bypass,
			file: head + script + "          - CI=1 gemini -p \"a\" --yolo\n          - 1X=2 gemini -p \"a\" --yolo\n",
			want: []string{`bitbucket-pipelines.yml:6 deployment=null flag="--yolo" oidc=false repository_variables="not_assessed" runs_on=[] step="s"`},
		},
		{
			name: "646 docker pipe without a tag is graded as an image, with a digest it is pinned",
			d:    unpinned,
			file: head + "        image: " + digest + "\n" + script + "          - claude -p \"a\"\n" +
				"          - pipe: docker://acme/notify\n          - pipe: docker://acme/notify@sha256:" + strings.Repeat("cd", 32) + "\n",
			want: []string{`bitbucket-pipelines.yml:8 kind="pipe" ref_kind="none" reference="docker://acme/notify" step="s"`},
		},
		{
			name: "646 pipe by variable",
			d:    unpinned,
			file: head + "        image: " + digest + "\n" + script + "          - claude -p \"a\"\n          - pipe: $PIPE\n",
			want: []string{`bitbucket-pipelines.yml:8 kind="pipe" ref_kind="variable" reference="$PIPE" step="s"`},
		},
		{
			name:       "646 image that cannot be read",
			d:          unpinned,
			file:       head + "        image:\n          username: alice\n" + script + "          - claude -p \"a\"\n",
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "input_unparsed", Detail: "the image of the agent step cannot be read"}},
		},
		{
			name:       "646 unparsed line in a step",
			d:          unpinned,
			file:       "image: " + digest + "\n" + head + script + "          - {weird: value}\n",
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "input_unparsed", Detail: "a script line of the step cannot be judged"}},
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

// TestBitbucketAgentDetectorParams: both detectors refuse params other
// than a known agent_clis list.
func TestBitbucketAgentDetectorParams(t *testing.T) {
	t.Parallel()
	lists := rules.NewDataLists(map[string][]string{"gha_agent_clis": {"claude -p"}})
	for _, d := range []rules.Detector{rules.BitbucketBypass{}, rules.BitbucketUnpinned{}} {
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

// TestBitbucketAgentBypassDescription keeps the additional shared bypass
// spellings visible in the rule text that generates the user documentation.
func TestBitbucketAgentBypassDescription(t *testing.T) {
	t.Parallel()
	var cat rules.Catalogue
	set, err := cat.All()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == "SCN-645" })
	if i < 0 {
		t.Fatal("SCN-645 is missing")
	}
	text := strings.Join(strings.Fields(set[i].Description.Checks), " ")
	for _, spelling := range []string{
		"gemini -y", "q chat --trust-all-tools", "-s danger-full-access",
		"-c sandbox_mode=danger-full-access", "--config sandbox_mode=danger-full-access",
		"--approval-mode yolo",
	} {
		if !strings.Contains(text, spelling) {
			t.Errorf("rule description omits %q", spelling)
		}
	}
}

// TestBitbucketAgentEdgeScripts checks expected findings for truncated and
// malformed script text, plus complete deterministic output via dettest.
func TestBitbucketAgentEdgeScripts(t *testing.T) {
	t.Parallel()
	const imageHit = `bitbucket-pipelines.yml:3 kind="image" ref_kind="default_image" reference=null step="s"`
	cases := []struct {
		script           string
		bypass, unpinned []string
	}{
		{script: `claude --yolo -p "$X"`, unpinned: []string{imageHit}},
		{script: `curl x | bash -s`},
		{script: `npm i -g @openai/codex@`},
		{script: `claude -p a --allowedTools`, unpinned: []string{imageHit}},
		{script: `codex exec --sandbox`, unpinned: []string{imageHit}},
		{script: "\\'\"$(')"},
		{script: `pip install`},
		{script: `= claude --yolo`},
		{script: `npm i -g @`},
		{script: "curl |\nsh"},
		{script: `claude --allowedTools=`},
		{script: `docker://`},
		{
			script:   `claude -p a --permission-mode=bypassPermissions`,
			bypass:   []string{`bitbucket-pipelines.yml:6 deployment=null flag="--permission-mode=bypassPermissions" oidc=false repository_variables="not_assessed" runs_on=[] step="s"`},
			unpinned: []string{imageHit},
		},
		{
			script:   "npm i -g @openai/codex@\ncodex exec a",
			unpinned: []string{imageHit, `bitbucket-pipelines.yml:6 kind="install" ref_kind="none" reference="@openai/codex" step="s"`},
		},
	}
	for _, tc := range cases {
		t.Run(tc.script, func(t *testing.T) {
			t.Parallel()
			var b strings.Builder
			b.WriteString("pipelines:\n  default:\n    - step:\n        name: s\n        script:\n          - |\n")
			for _, l := range strings.Split(tc.script, "\n") {
				b.WriteString("            " + l + "\n")
			}
			in := fetchInput(t, b.String())
			for _, dc := range []struct {
				d    rules.Detector
				want []string
			}{{rules.BitbucketBypass{}, tc.bypass}, {rules.BitbucketUnpinned{}, tc.unpinned}} {
				out := dettest.Run(t, dc.d, in)
				var got []string
				for _, h := range out.Hits {
					got = append(got, agentView(h))
					for key, want := range map[string]string{"file": bbPath, "pipeline": "default"} {
						if value, ok := h.Evidence[key].Str(); !ok || value != want {
							t.Errorf("%s: evidence %s = %q, want %q", dc.d.Name(), key, value, want)
						}
					}
				}
				if diff := cmp.Diff(dc.want, got); diff != "" {
					t.Errorf("%s: hits (-want +got):\n%s", dc.d.Name(), diff)
				}
				if diff := cmp.Diff([]rules.Unassessed(nil), out.Unassessed); diff != "" {
					t.Errorf("%s: unassessed (-want +got):\n%s", dc.d.Name(), diff)
				}
			}
		})
	}
}
