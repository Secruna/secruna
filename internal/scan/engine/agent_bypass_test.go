// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// scanWorkflow runs the given built-in rules over a repository with the one
// workflow file data, through the public scan entry point.
func scanWorkflow(t *testing.T, data string, ids ...string) Result {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, ".github", "workflows")
	for _, d := range []string{filepath.Join(root, ".git"), dir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "audit.yml"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	var selected []*rules.Rule
	for _, id := range ids {
		selected = append(selected, builtinRule(t, id))
	}
	res, err := Scan(t.Context(), Options{Paths: []string{root}, Rules: selected})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// bypassJob is a read-only issue_comment workflow with one job of the steps.
func bypassJob(steps ...string) string {
	return "on: issue_comment\njobs:\n  audit:\n    permissions: {contents: read}\n    steps:\n      - " + strings.Join(steps, "\n      - ") + "\n"
}

func claudeStep(input, value string) string {
	return "uses: anthropics/claude-code-action@v1\n        with: {" + input + ": " + strconv.Quote(value) + "}"
}

// TestBypassSpellings: every catalogue spelling of an unrestricted Bash tool
// is found in claude_args and in a run line, whatever the quoting, the
// position in the list and the layout; a constrained Bash tool is not.
func TestBypassSpellings(t *testing.T) {
	for _, tc := range []struct {
		args string
		want int
	}{
		{"--allowedTools Bash", 1},
		{"--allowedTools=Bash", 1},
		{"--allowed-tools=Bash", 1},
		{"--allowedTools 'Bash'", 1},
		{`--allowedTools "Bash"`, 1},
		{`--allowedTools="Bash"`, 1},
		{`--allowedTools "Bash(*)"`, 1},
		{"--allowedTools 'Read' 'Bash'", 1},
		{`--allowedTools "Read" "Edit" "Bash"`, 1},
		{`--allowedTools "Read,Edit,Bash"`, 1},
		{`--allowedTools "Read, Edit, Bash"`, 1},
		{`--allowedTools "Read Edit Bash"`, 1},
		{`--allowedTools "Bash,Read"`, 1},
		{`--allowedTools "Bash Read"`, 1},
		{"--allowedTools Read,Bash", 1},
		{"--allowedTools Read Bash", 1},
		{"--allowedTools Bash,Read", 1},
		{`--allowedTools "Bash(git log *),Bash"`, 1},
		{`--allowedTools "Bash(git log *)" "Bash(*)"`, 1},
		{`--allowedTools Read --allowedTools Bash`, 1},
		{`--model small --allowedTools Bash --max-turns 3`, 1},
		{`--append-system-prompt "be brief" --allowedTools Bash`, 1},
		{`--allowedTools "mcp__docs__search,Bash"`, 1},
		{"--permission-mode=bypassPermissions", 1},
		{`--permission-mode "bypassPermissions"`, 1},
		{`--permission-mode 'bypassPermissions'`, 1},
		{"--dangerously-skip-permissions --model small", 1},
		{`"--dangerously-skip-permissions"`, 1},

		{`--allowedTools "Bash(git status)"`, 0},
		{`--allowedTools "Bash(git status)" Read`, 0},
		{`--allowedTools "Read,Bash(npm test:*)"`, 0},
		{`--allowedTools "BashOutput"`, 0},
		{`--allowedTools "Read" --disallowedTools "Bash"`, 0},
		{`--disallowedTools Bash`, 0},
		{`--disallowed-tools "Bash(*)"`, 0},
		{`--permission-mode plan`, 0},
	} {
		for name, step := range map[string]string{
			"input": claudeStep("claude_args", tc.args),
			"run":   "run: |\n          claude -p review " + tc.args,
			"split": "run: |\n          claude -p review \\\n            " + tc.args,
		} {
			t.Run(name+"/"+tc.args, func(t *testing.T) {
				res := scanWorkflow(t, bypassJob(step), "SCN-605")
				if len(res.Findings) != tc.want || len(res.NotAssessed) != 0 {
					t.Errorf("findings = %d, want %d; not assessed: %v", len(res.Findings), tc.want, res.NotAssessed)
				}
			})
		}
	}
}

// TestBypassCodexArgs: codex-args takes a shell string or a JSON array; a
// bypass is found in both.
func TestBypassCodexArgs(t *testing.T) {
	for args, want := range map[string]int{
		"--yolo":                                 1,
		`["--yolo"]`:                             1,
		`["exec", "--yolo", "--json"]`:           1,
		`["--sandbox", "danger-full-access"]`:    1,
		`["--sandbox","danger-full-access"]`:     1,
		`["--sandbox=danger-full-access"]`:       1,
		`--sandbox "danger-full-access"`:         1,
		`--sandbox='danger-full-access'`:         1,
		"-s danger-full-access":                  1,
		"-c sandbox_mode=danger-full-access":     1,
		`-c sandbox_mode="danger-full-access"`:   1,
		`["--sandbox", "workspace-write"]`:       0,
		"--sandbox read-only":                    0,
		"--yolo-mode-docs":                       0,
		"-c sandbox_mode=workspace-write":        0,
		`["--output-schema", "no--yolo.schema"]`: 0,
	} {
		t.Run(args, func(t *testing.T) {
			step := "uses: openai/codex-action@v1\n        with: {codex-args: " + strconv.Quote(args) + "}"
			res := scanWorkflow(t, bypassJob(step), "SCN-605")
			if len(res.Findings) != want || len(res.NotAssessed) != 0 {
				t.Errorf("findings = %d, want %d; not assessed: %v", len(res.Findings), want, res.NotAssessed)
			}
		})
	}
}

// TestBypassPromptInput: the text of a prompt input is not an argument of the
// agent, so a flag named there is no finding; the same text in an argument
// input is.
func TestBypassPromptInput(t *testing.T) {
	const text = "Reject changes that add --dangerously-skip-permissions or --allowedTools Bash to a script"
	for input, want := range map[string]int{
		"prompt": 0, "Prompt": 0, "direct_prompt": 0, "override_prompt": 0, "custom_instructions": 0,
		"system_prompt": 0, "append_system_prompt": 0,
		"claude_args": 1, "settings": 1, "unknown_input": 1,
	} {
		t.Run(input, func(t *testing.T) {
			res := scanWorkflow(t, bypassJob(claudeStep(input, text)), "SCN-605")
			if len(res.Findings) != want || len(res.NotAssessed) != 0 {
				t.Errorf("findings = %d, want %d; not assessed: %v", len(res.Findings), want, res.NotAssessed)
			}
		})
	}
}

// TestBypassFingerprints: two bypasses in one job have fingerprints of their
// own, so that removing one does not give its fingerprint, and with it its
// baseline entry, to the other. Those of run lines do not depend on the order
// of the steps; those of inputs do, because their anchor has the step index.
func TestBypassFingerprints(t *testing.T) {
	fingerprints := func(steps ...string) []string {
		var out []string
		for _, f := range scanWorkflow(t, bypassJob(steps...), "SCN-605").Findings {
			out = append(out, f.Fingerprint)
		}
		slices.Sort(out)
		return out
	}
	for name, steps := range map[string][2]string{
		"input": {claudeStep("claude_args", "--dangerously-skip-permissions"), claudeStep("claude_args", "--allowedTools Bash")},
		"run":   {"run: codex exec --yolo review", "run: codex exec --sandbox danger-full-access review"},
	} {
		t.Run(name, func(t *testing.T) {
			both, first, second := fingerprints(steps[0], steps[1]), fingerprints(steps[0]), fingerprints(steps[1])
			if len(both) != 2 || len(first) != 1 || len(second) != 1 {
				t.Fatalf("findings = %d, %d, %d; want 2, 1, 1", len(both), len(first), len(second))
			}
			if first[0] == second[0] {
				t.Error("two different bypasses share one fingerprint")
			}
			if name == "input" {
				if both[0] == both[1] {
					t.Error("two findings share one fingerprint")
				}
				return
			}
			if want := slices.Sorted(slices.Values([]string{first[0], second[0]})); !slices.Equal(both, want) {
				t.Errorf("fingerprints of both = %v, want those of each alone %v", both, want)
			}
			if reversed := fingerprints(steps[1], steps[0]); !slices.Equal(both, reversed) {
				t.Errorf("reordered steps: fingerprints %v, want %v", reversed, both)
			}
		})
	}
}

// TestWidenedAgreesWithExposure: SCN-603 restates in its cases when SCN-601
// reports a job. Over the combinations of trigger, permissions and secrets,
// a widened job is high exactly when SCN-601 does not report it.
func TestWidenedAgreesWithExposure(t *testing.T) {
	for _, trigger := range []string{"push", "issue_comment", "pull_request", "pull_request_target", "[push, issues]", "workflow_run", "workflow_dispatch"} {
		for _, perms := range []string{"", "permissions: {}", "permissions: read-all", "permissions: write-all", "permissions: {contents: read}", "permissions: {contents: write}", "permissions: {contents: read, id-token: write}", "permissions: {contents: none}"} {
			for _, env := range []string{"", "env: {EXTRA: '${{ secrets.EXTRA }}'}", "env: {ALL: '${{ toJSON(secrets) }}'}", "env: {TOKEN: '${{ secrets.GITHUB_TOKEN }}'}"} {
				t.Run(trigger+"/"+perms+"/"+env, func(t *testing.T) {
					data := "on: " + trigger + "\njobs:\n  audit:\n"
					for _, line := range []string{perms, env} {
						if line != "" {
							data += "    " + line + "\n"
						}
					}
					data += "    steps:\n      - " + claudeStep("allowed_bots", "*") + "\n"
					exposed, severity := false, ""
					for _, f := range scanWorkflow(t, data, "SCN-601", "SCN-603").Findings {
						if f.RuleID == "SCN-601" {
							exposed = true
						} else {
							severity = f.Severity
						}
					}
					want := "high"
					if exposed {
						want = "critical"
					}
					if severity != want {
						t.Errorf("SCN-603 severity = %q, want %q (SCN-601 reported: %v)", severity, want, exposed)
					}
				})
			}
		}
	}
}

// TestWidenedUnreadableTrigger: with a trigger that cannot be read SCN-601 is
// not assessed and SCN-603 keeps its default severity: an unknown trigger does
// not lower it.
func TestWidenedUnreadableTrigger(t *testing.T) {
	for name, on := range map[string]string{"scalar": "on: 7\n", "absent": ""} {
		t.Run(name, func(t *testing.T) {
			res := scanWorkflow(t, on+"jobs:\n  audit:\n    permissions: {contents: write}\n    steps:\n      - "+claudeStep("allowed_bots", "*")+"\n", "SCN-601", "SCN-603")
			if len(res.Findings) != 1 || res.Findings[0].RuleID != "SCN-603" || res.Findings[0].Severity != "critical" || len(res.Findings[0].Related) != 0 {
				t.Errorf("findings = %+v, want one unlinked critical SCN-603", res.Findings)
			}
			if !slices.ContainsFunc(res.NotAssessed, func(n schema.NotAssessed) bool { return n.RuleID == "SCN-601" }) {
				t.Errorf("not assessed = %v, want SCN-601", res.NotAssessed)
			}
		})
	}
}

// TestLabellingModelCredential: the model credential of the agent is not
// another secret of an issue-labelling job when it is passed in env.
func TestLabellingModelCredential(t *testing.T) {
	for name, tc := range map[string]struct{ env, want string }{
		"model credential": {"{ANTHROPIC_API_KEY: '${{ secrets.ANTHROPIC_API_KEY }}'}", "medium"},
		"other secret":     {"{EXTRA: '${{ secrets.EXTRA }}'}", "high"},
		"both":             {"{ANTHROPIC_API_KEY: '${{ secrets.ANTHROPIC_API_KEY }}', EXTRA: '${{ secrets.EXTRA }}'}", "high"},
		"other name":       {"{ANTHROPIC_API_KEY: '${{ secrets.DEPLOY_KEY }}'}", "high"},
		"every secret":     {"{ALL: '${{ toJSON(secrets) }}'}", "high"},
	} {
		t.Run(name, func(t *testing.T) {
			res := scanWorkflow(t, "on: push\njobs:\n  audit:\n    permissions: {issues: write}\n    steps:\n      - "+claudeStep("allowed_bots", "*")+"\n        env: "+tc.env+"\n", "SCN-603")
			if len(res.Findings) != 1 || res.Findings[0].Severity != tc.want {
				t.Errorf("findings = %+v, want one %s", res.Findings, tc.want)
			}
		})
	}
}
