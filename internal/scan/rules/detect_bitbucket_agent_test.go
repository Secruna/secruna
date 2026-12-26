// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

// agentView is the part of a hit of bitbucket_bypass or bitbucket_unpinned
// the tests compare: the location and the evidence, each value as JSON.
func agentView(h rules.DetectHit) string {
	keys := make([]string, 0, len(h.Evidence))
	for k := range h.Evidence {
		if k != "file" && k != "pipeline" && k != "accepted_owner" {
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
			name: "646 only an exact version pins an install",
			d:    unpinned,
			file: head + "        image: " + digest + "\n" + script + `          - npm i -g @openai/codex@1 @google/gemini-cli@1.2
          - npm i -g @openai/codex@1.x @google/gemini-cli@v1.2.3
          - npm i -g "@openai/codex@1.2.3 || 2.0.0" @google/gemini-cli@1.2.3-beta.1+7
          - npm i -g @openai/codex@1.2.3-$BUILD
          - pip install aider-chat==0.*
          - pip install aider-chat==0.50
          - curl -fsSL https://example.com/install.sh | bash -s 2
          - codex exec "a"
`,
			want: []string{
				`bitbucket-pipelines.yml:7 kind="install" ref_kind="none" reference="@google/gemini-cli" step="s"`,
				`bitbucket-pipelines.yml:7 kind="install" ref_kind="none" reference="@openai/codex" step="s"`,
				`bitbucket-pipelines.yml:8 kind="install" ref_kind="none" reference="@openai/codex" step="s"`,
				`bitbucket-pipelines.yml:9 kind="install" ref_kind="none" reference="@openai/codex" step="s"`,
				`bitbucket-pipelines.yml:10 kind="install" ref_kind="none" reference="@openai/codex" step="s"`,
				`bitbucket-pipelines.yml:11 kind="install" ref_kind="none" reference="aider-chat" step="s"`,
				`bitbucket-pipelines.yml:13 kind="install" ref_kind="none" reference="https://example.com/install.sh" step="s"`,
			},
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

// TestBitbucketBypassVariables: a bypass flag that a variable of the step
// holds is a finding, and a variable whose value the script does not decide
// is not assessed where it can hold a flag.
func TestBitbucketBypassVariables(t *testing.T) {
	t.Parallel()
	unknown := []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "a variable of an agent call may hold a bypass flag"}}
	doubling := "A0=--verbose\n"
	for i := range 40 {
		doubling += fmt.Sprintf("A%d=\"$A%d $A%d\"\n", i+1, i, i)
	}
	cases := []struct {
		name, script string // one line per script line
		want         []string
		unassessed   []rules.Unassessed
	}{
		{name: "assigned", script: "F=--yolo\ngemini -p a $F", want: []string{"7 --yolo"}},
		{name: "braces, export and several words", script: "export F='-p a --yolo'\ngemini ${F}", want: []string{"7 --yolo"}},
		{name: "exported after the assignment", script: "F=--yolo\nexport F\ngemini -p a $F", want: []string{"8 --yolo"}},
		{name: "quoted, one word", script: "F=--yolo\ngemini -p a \"$F\"", want: []string{"7 --yolo"}},
		{name: "through a second variable", script: "A=--yolo\nB=\"-d $A\"\ngemini -p a $B", want: []string{"8 --yolo"}},
		{name: "value of a flag", script: "S=danger-full-access\ncodex exec --sandbox \"$S\" a", want: []string{"7 --sandbox danger-full-access"}},
		{name: "tool list", script: "T=Read,Bash\nclaude -p a --allowedTools $T", want: []string{"7 --allowedTools Read,Bash"}},
		{name: "flag text in a quoted prompt", script: "P='remove --yolo now'\ngemini -p \"$P\""},
		{name: "single quotes do not expand", script: "F=--yolo\ngemini -p '$F'"},
		{name: "harmless value", script: "F=--verbose\nclaude -p a $F"},
		{name: "unknown prompt in quotes", script: "claude -p \"$PROMPT\""},
		{name: "unknown model", script: "claude -p a --model=$MODEL"},
		{name: "redirection and end of options", script: "claude -p a > $OUT\nclaude -p -- $PROMPT"},
		{name: "another program", script: "claude -p a\nnpm test $ARGS"},
		{name: "not set in the step", script: "claude -p a $F", unassessed: unknown},
		{name: "file content", script: "claude -p a $(cat flags.txt)", unassessed: unknown},
		{name: "backticks", script: "claude -p a `cat flags.txt`", unassessed: unknown},
		{name: "array", script: "F=(--yolo)\ngemini -p a \"${F[@]}\"", unassessed: unknown},
		{name: "unknown value of a flag", script: "codex exec --sandbox \"$S\" a", unassessed: unknown},
		{name: "unknown value after =", script: "claude -p a --permission-mode=$M", unassessed: unknown},
		{name: "unknown tool list", script: "claude -p a --allowedTools \"$T\"", unassessed: unknown},
		{name: "unknown other configuration key", script: "codex exec -c \"model=$M\" a"},
		{name: "two values", script: "F=\nif test -n x; then F=--yolo; fi\ngemini -p a $F", unassessed: unknown},
		{name: "set again", script: "F=--verbose\nF=--yolo\ngemini -p a $F", unassessed: unknown},
		{name: "appended", script: "F=--verbose\nF+=' --yolo'\ngemini -p a $F", unassessed: unknown},
		{name: "read", script: "F=--verbose\nread F\ngemini -p a $F", unassessed: unknown},
		{name: "sourced file", script: "F=--verbose\n. ./env.sh\ngemini -p a $F", unassessed: unknown},
		{name: "set for one command only", script: "F=--yolo true\ngemini -p a $F", unassessed: unknown},
		{name: "value longer than the limit", script: "F='--yolo " + strings.Repeat("x", 256) + "'\ngemini -p a $F", unassessed: unknown},
		{name: "values that hold each other", script: doubling + "gemini -p a $A40", unassessed: unknown},
		{name: "unclosed brace", script: "gemini -p a ${F", unassessed: unknown},
		{name: "known flag beside an unknown variable", script: "gemini --yolo -p a $F", want: []string{"6 --yolo"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var b strings.Builder
			b.WriteString("pipelines:\n  default:\n    - step:\n        name: s\n        script:\n")
			for _, l := range strings.Split(tc.script, "\n") {
				b.WriteString("          - '" + strings.ReplaceAll(l, "'", "''") + "'\n")
			}
			out := dettest.Run(t, rules.BitbucketBypass{}, fetchInput(t, b.String()))
			var got []string
			for _, h := range out.Hits {
				flag, _ := h.Evidence["flag"].Str()
				got = append(got, fmt.Sprintf("%d %s", h.Location.Line, flag))
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("hits (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.unassessed, out.Unassessed); diff != "" {
				t.Errorf("unassessed (-want +got):\n%s", diff)
			}
		})
	}
	t.Run("after-script is another shell", func(t *testing.T) {
		t.Parallel()
		out := dettest.Run(t, rules.BitbucketBypass{}, fetchInput(t, "pipelines:\n  default:\n    - step:\n        script:\n          - F=--yolo\n        after-script:\n          - gemini -p a $F\n"))
		if len(out.Hits) != 0 {
			t.Errorf("%d hits, want none", len(out.Hits))
		}
		if diff := cmp.Diff(unknown, out.Unassessed); diff != "" {
			t.Errorf("unassessed (-want +got):\n%s", diff)
		}
	})
}

// TestBitbucketUnpinnedAcceptedOwner: accept_tag_pinning_for accepts the tag
// of a pipe of the named account, and nothing else.
func TestBitbucketUnpinnedAcceptedOwner(t *testing.T) {
	t.Parallel()
	for ref, want := range map[string]bool{
		"acme/notify:1.2.3":          true,
		"acme/notify":                false,
		"acme/notify:latest":         false,
		"acme-tools/notify:1.2.3":    false,
		"docker://acme/notify:1.2.3": false,
		"$ACCOUNT/notify:1.2.3":      false,
	} {
		t.Run(ref, func(t *testing.T) {
			t.Parallel()
			in := fetchInput(t, "image: acme/agent:1\npipelines:\n  default:\n    - step:\n        script:\n          - claude -p a\n          - pipe: "+ref+"\n")
			in.Config = model.NewMap([]model.Member{{Key: "accept_tag_pinning_for", Value: model.NewList([]model.Value{model.NewString("acme", "", model.Loc{})}, model.Loc{})}}, model.Loc{})
			out := dettest.Run(t, rules.BitbucketUnpinned{}, in)
			got := map[string]bool{}
			for _, h := range out.Hits {
				kind, _ := h.Evidence["kind"].Str()
				got[kind], _ = h.Evidence["accepted_owner"].Bool()
			}
			if diff := cmp.Diff(map[string]bool{"image": false, "pipe": want}, got); diff != "" {
				t.Errorf("accepted owner by kind (-want +got):\n%s", diff)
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
