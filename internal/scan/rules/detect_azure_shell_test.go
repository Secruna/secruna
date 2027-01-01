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

// azureScriptStep is a step of the given kind with a block script.
func azureScriptStep(kind, script string) string {
	return "- " + kind + ": |\n    " + strings.ReplaceAll(script, "\n", "\n    ") + "\n"
}

// azureEvidence lists one evidence field of every hit.
func azureEvidence(out rules.DetectOutput, key string) []string {
	var got []string
	for _, h := range out.Hits {
		s, _ := h.Evidence[key].Str()
		got = append(got, s)
	}
	return got
}

// A PowerShell or cmd script is either read or not assessed: a bypass flag in
// it is never dropped without a trace.
func TestAzureShellCommands(t *testing.T) {
	const flag = "--dangerously-skip-permissions"
	hit := []string{flag}
	for _, tc := range []struct {
		name, kind, script string
		want               []string
		unassessed         bool
	}{
		{"continuation", "pwsh", "claude `\n  -p audit `\n  " + flag, hit, false},
		{"one continuation", "powershell", "claude `\n  " + flag, hit, false},
		{"call operator", "pwsh", "& claude -p audit " + flag, hit, false},
		{"quoted call operator", "pwsh", "& 'claude' -p audit " + flag, hit, false},
		{"path with extension", "pwsh", "C:\\tools\\claude.exe -p audit " + flag, hit, false},
		{"command names ignore case", "pwsh", "Claude.cmd -p audit " + flag, hit, false},
		{"variable argument", "pwsh", "claude -p $env:PROMPT " + flag, hit, false},
		{"printed text", "pwsh", "Write-Host 'claude " + flag + "'", nil, false},
		{"comment", "pwsh", "# claude " + flag + "\nWrite-Host ok", nil, false},
		{"JSON argument", "pwsh", "az rest --body '{\"a\": 1}'", nil, false},
		{"escaped quote", "pwsh", "claude -p \"say `\"hi`\"\" " + flag, nil, true},
		{"block comment", "pwsh", "<# note #> claude " + flag, nil, true},
		{"here-string", "pwsh", "$p = @'\nit's\n'@\nclaude -p $p " + flag, nil, true},
		{"try block", "pwsh", "try { claude -p audit " + flag + " } catch { exit 1 }", nil, true},
		{"assigned output", "pwsh", "$r = claude -p audit " + flag, nil, true},
		{"splatted arguments", "pwsh", "claude -p audit @options", nil, true},
		{"started process", "pwsh", "Start-Process claude -ArgumentList '" + flag + "'", nil, true},
		{"evaluated text", "pwsh", "Invoke-Expression 'claude " + flag + "'", nil, true},
		{"nested PowerShell", "bash", "pwsh -Command 'claude " + flag + "'", nil, true},
		{"cmd continuation", "script", "claude -p audit ^\n  " + flag, hit, false},
		{"cmd call", "script", "call claude.cmd -p audit " + flag, hit, false},
		{"cmd path", "script", "C:\\tools\\claude.exe -p audit " + flag, hit, false},
		{"cmd remark", "script", "REM claude " + flag, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := dettest.Run(t, circleAgentDetector(t, "azure_bypass"), azureAgentInput(t, "steps:\n"+azureScriptStep(tc.kind, tc.script)))
			if diff := cmp.Diff(tc.want, azureEvidence(out, "flag")); diff != "" {
				t.Error(diff)
			}
			if (len(out.Unassessed) != 0) != tc.unassessed {
				t.Errorf("unassessed %+v, want %v", out.Unassessed, tc.unassessed)
			}
		})
	}
}

// The shell of a task step decides how its inline script is read.
func TestAzureTaskShell(t *testing.T) {
	const script = "claude `\n  -p audit `\n  --yolo\ncodex `\n  --yolo"
	for _, tc := range []struct {
		name, task, inputs string
		hits               int
	}{
		{"PowerShell task", "PowerShell@2", "", 1},
		{"Azure CLI with PowerShell Core", "AzureCLI@2", "    scriptType: pscore\n", 1},
		{"Azure CLI with PowerShell", "AzureCLI@2", "    scriptType: ps\n", 1},
		{"Azure CLI with an expression", "AzureCLI@2", "    scriptType: $(shell)\n", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := "inlineScript"
			if tc.task == "PowerShell@2" {
				key = "script"
			}
			source := "steps:\n- task: " + tc.task + "\n  inputs:\n" + tc.inputs + "    " + key + ": |\n      " + strings.ReplaceAll(script, "\n", "\n      ") + "\n"
			out := dettest.Run(t, circleAgentDetector(t, "azure_bypass"), azureAgentInput(t, source))
			if len(out.Hits) != tc.hits || (len(out.Unassessed) == 0) != (tc.hits > 0) {
				t.Fatalf("%+v", out)
			}
		})
	}
}

// A step that runs a script file runs commands that the pipeline file does not
// show, so neither rule calls the file clean, with or without a visible agent.
func TestAzureCalledScripts(t *testing.T) {
	for _, tc := range []struct {
		kind, script string
		unassessed   bool
	}{
		{"bash", "./scripts/agent.sh", true},
		{"bash", "bash scripts/agent.sh", true},
		{"bash", "source scripts/env.sh", true},
		{"bash", "$RUNNER audit", true},
		{"bash", "curl -o i.sh https://example.com/i.sh && sh i.sh", true},
		{"pwsh", "./scripts/agent.ps1", true},
		{"pwsh", ".\\scripts\\agent.ps1 -Fast", true},
		{"pwsh", ". ./scripts/env.ps1", true},
		{"bash", "pwsh -File scripts/audit.ps1", true},
		{"script", "scripts\\build.cmd", true},
		{"script", "call build.bat", true},
		{"bash", "bash -c \"$CMD\"", true},
		{"bash", "bash -c 'echo ok'", false},
		{"bash", "chmod +x scripts/agent.sh", false},
		{"bash", "make build", false},
		{"script", "npm.cmd ci", false},
	} {
		for _, name := range []string{"azure_bypass", "azure_unpinned"} {
			for _, agent := range []string{"", "- bash: claude -p audit\n"} {
				out := dettest.Run(t, circleAgentDetector(t, name), azureAgentInput(t, "steps:\n"+azureScriptStep(tc.kind, tc.script)+agent))
				if len(out.Hits) != 0 || (len(out.Unassessed) != 0) != tc.unassessed {
					t.Errorf("%s %q, agent %q: %+v, want unassessed %v", name, tc.script, agent, out, tc.unassessed)
				}
			}
		}
	}
}

// A script file that the rule cannot read leaves the step not assessed, but
// does not hide the bypass flag of a command that the step shows.
func TestAzureCalledScriptKeepsFindings(t *testing.T) {
	const call, agent = `sh "$DIR/install.sh"`, `"$DIR/bin/claude" -p audit --dangerously-skip-permissions`
	for _, script := range []string{call + "\n" + agent, agent + "\n" + call} {
		out := dettest.Run(t, circleAgentDetector(t, "azure_bypass"), azureAgentInput(t, "steps:\n"+azureScriptStep("bash", script)))
		if diff := cmp.Diff([]string{"--dangerously-skip-permissions"}, azureEvidence(out, "flag")); diff != "" {
			t.Errorf("%q: %s", script, diff)
		}
		if len(out.Unassessed) != 1 {
			t.Errorf("%q: unassessed %+v, want one record", script, out.Unassessed)
		}
	}
}

// A program in a directory that a variable names is judged by its name, as in
// a literal path, when the whole path is one quoted word. Any other variable
// program, and one that runs its arguments, stays not assessed.
func TestAzureVariableDirectory(t *testing.T) {
	const flag = "--dangerously-skip-permissions"
	hit := []string{flag}
	for _, tc := range []struct {
		name, kind, script string
		want               []string
		unassessed         bool
	}{
		{"agent", "bash", `"$DIR/claude" -p audit ` + flag, hit, false},
		{"agent after a wrapper", "bash", `exec "${DIR}/bin/claude" -p audit ` + flag, hit, false},
		{"agent in a shell body", "bash", "bash -c '\n\"$DIR/claude\" " + flag + " '", hit, false},
		{"another program", "bash", `"$DIR/scanner" "$@" -- "$TARGET"`, nil, false},
		{"programs with a common prefix", "bash", "\"$DIR/scan-base\" x\nif true; then \"$DIR/scan\"; fi", nil, false},
		{"unquoted", "bash", "$DIR/scanner audit", nil, true},
		{"unquoted between empty quotes", "bash", `""$DIR/scanner"" audit`, nil, true},
		{"quoted name only", "bash", `$DIR"/scanner" audit`, nil, true},
		{"quoted elsewhere", "bash", "echo \"$DIR/scanner\"\n$DIR\"/scanner\" audit", nil, true},
		{"escaped elsewhere", "bash", "echo \"$DIR/scanner\"\n$DIR/scan\\ner audit", nil, true},
		{"variable name", "bash", `"$DIR/$NAME" audit`, nil, true},
		{"variable program", "bash", `"$PROGRAM" audit`, nil, true},
		{"default value", "bash", `"${DIR:-bin}/scanner" audit`, nil, true},
		{"script file", "bash", `"$DIR/scan.sh" audit`, nil, true},
		{"batch file", "bash", `"$DIR/scan.cmd" audit`, nil, true},
		{"script of a shell", "bash", `sh "$DIR/scanner"`, nil, true},
		{"shell", "bash", `"$DIR/bash" -c 'claude ` + flag + `'`, nil, true},
		{"wrapper", "bash", `"$DIR/env" claude ` + flag, nil, true},
		{"interpreter", "bash", `"$DIR/python3" run.py`, nil, true},
		{"find", "bash", `"$DIR/find" . -exec claude ` + flag + ` ';'`, nil, true},
		{"PowerShell", "pwsh", `& "$DIR/scanner" audit`, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := dettest.Run(t, circleAgentDetector(t, "azure_bypass"), azureAgentInput(t, "steps:\n"+azureScriptStep(tc.kind, tc.script)))
			if diff := cmp.Diff(tc.want, azureEvidence(out, "flag")); diff != "" {
				t.Error(diff)
			}
			if (len(out.Unassessed) != 0) != tc.unassessed {
				t.Errorf("unassessed %+v, want %v", out.Unassessed, tc.unassessed)
			}
		})
	}
	const install = `"$DIR/npm" install -g @anthropic-ai/claude-code`
	out := dettest.Run(t, circleAgentDetector(t, "azure_unpinned"), azureAgentInput(t, "steps:\n"+azureScriptStep("bash", install)+"- bash: claude -p audit\n"))
	if diff := cmp.Diff([]string{"@anthropic-ai/claude-code"}, azureEvidence(out, "reference")); diff != "" || len(out.Unassessed) != 0 {
		t.Errorf("install: %s %+v", diff, out.Unassessed)
	}
}

// Every entry of the shared CLI and bypass lists works in an Azure step.
func TestAzureSharedLists(t *testing.T) {
	for _, v := range rules.BuiltinListValues("gha_agent_clis") {
		out := dettest.Run(t, circleAgentDetector(t, "azure_unpinned"), azureAgentInput(t, "container: acme/agent\nsteps:\n- bash: "+v+" audit\n"))
		if len(out.Hits) != 1 || len(out.Unassessed) != 0 {
			t.Errorf("agent CLI %q: %+v", v, out)
		}
	}
	commands := map[string]string{ // command: flag evidence
		"codex -s danger-full-access":                          "-s danger-full-access",
		"codex exec -c sandbox_mode=danger-full-access":        "-c sandbox_mode=danger-full-access",
		`codex exec -c 'sandbox_mode="danger-full-access"'`:    "-c sandbox_mode=danger-full-access",
		"codex exec --config=sandbox_mode=danger-full-access":  "--config=sandbox_mode=danger-full-access",
		"gemini -p audit --approval-mode=yolo":                 "--approval-mode=yolo",
		"agent -p audit --force":                               "--force",
		"agent --print audit --yolo":                           "--yolo",
		"agent --force":                                        "", // another program of that name
		`codex exec -c 'sandbox_mode="workspace-write"' audit`: "",
	}
	for _, v := range rules.BuiltinListValues("bypass_flags") {
		_, flag, _ := strings.Cut(v, " -")
		commands[v] = "-" + flag
	}
	for command, flag := range commands {
		var want []string
		if flag != "" {
			want = []string{flag}
		}
		out := dettest.Run(t, circleAgentDetector(t, "azure_bypass"), azureAgentInput(t, "steps:\n"+azureScriptStep("bash", command)))
		if diff := cmp.Diff(want, azureEvidence(out, "flag")); diff != "" || len(out.Unassessed) != 0 {
			t.Errorf("%q: %s %+v", command, diff, out.Unassessed)
		}
	}
}

func TestAzureInstallVersions(t *testing.T) {
	const npm, pip, url = "@anthropic-ai/claude-code", "aider-chat", "https://example.com/i.sh"
	for _, tc := range []struct{ kind, command, want string }{
		{"bash", "npm install -g " + npm + "@v1.2.3", ""},
		{"bash", "npm install -g " + npm + "@=1.2.3", ""},
		{"bash", "npm install -g " + npm + "@1.2.3-beta.1+build", ""},
		{"bash", "npm install -g " + npm + "@1.2.3-", npm},
		{"bash", "npm install -g " + npm + "@01.2.3", npm},
		{"bash", "npm install -g " + npm + "@1.2", npm},
		{"bash", "npm install -g cc@npm:" + npm, npm},
		{"bash", "npm install -g cc@npm:" + npm + "@1.2.3", ""},
		{"script", "npm.cmd install -g " + npm, npm},
		{"pwsh", "npm install `\n  -g " + npm, npm},
		{"bash", "pip install aider-chat==0.5.1", ""},
		{"bash", "pip install aider-chat===0.5.1", ""},
		{"bash", "pip install 'aider-chat[browser] == 0.5.1'", ""},
		{"bash", "pip install 'aider-chat==0.5.1,<2'", ""},
		{"bash", "pip install 'aider-chat==0.5.1; python_version > \"3.9\"'", ""},
		{"bash", "pip install 'aider-chat>=0.5'", pip},
		{"bash", "pip install 'aider-chat~=0.5.1'", pip},
		{"bash", "pip install 'aider-chat==0.*'", pip},
		{"bash", "pip install 'aider-chat=='", pip},
		{"bash", "pip install 'aider-chat[browser]'", pip},
		{"bash", "pip install 'aider-chat; python_version > \"3.9\"'", pip},
		{"bash", "python3 -m pip install Aider_Chat", pip},
		{"bash", "pip install 'aider-chat @ https://example.com/a.whl'", pip},
		{"bash", "pip install 'aider-chat @ git+https://example.com/a.git@" + strings.Repeat("a", 40) + "'", ""},
		{"bash", "pip install aider-chat-tools", ""},
		{"bash", "uv tool install aider-chat@0.5.1", ""},
		{"bash", "uv tool install aider-chat@latest", pip},
		{"bash", "curl " + url + " | bash -s 1.0.58", ""},
		{"bash", "curl " + url + " | bash -s -- 1.0.58", ""},
		{"bash", "curl " + url + " | bash -s 1.x", url},
		{"bash", "curl " + url + " | bash -s -- latest", url},
		{"bash", "curl " + url + " | sudo -E bash -", url},
		{"bash", "curl " + url + " | tee i.log | bash", url},
		{"bash", "bash <(curl " + url + ")", url},
		{"bash", "cat notes.txt | bash", ""},
		{"pwsh", "irm " + url + " | iex", url},
		{"pwsh", "Invoke-WebRequest " + url + " | Invoke-Expression", url},
	} {
		t.Run(tc.command, func(t *testing.T) {
			out := dettest.Run(t, circleAgentDetector(t, "azure_unpinned"), azureAgentInput(t, "steps:\n"+azureScriptStep(tc.kind, tc.command)+"- script: claude -p audit\n"))
			var want []string
			if tc.want != "" {
				want = []string{tc.want}
			}
			if diff := cmp.Diff(want, azureEvidence(out, "reference")); diff != "" || len(out.Unassessed) != 0 {
				t.Fatal(diff, out.Unassessed)
			}
		})
	}
}

// A digest or ref that is not well formed pins nothing; what is left of the
// reference decides the grade.
func TestAzureMalformedPins(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for ref, want := range map[string]string{
		"acme/agent@sha256:abc":                "none",
		"acme/agent:1@sha256:abc":              "tag",
		"acme/agent@":                          "none",
		"acme/agent:":                          "none",
		"example.com:5000/agent":               "none",
		"acme/agent@sha256:" + digest + "a":    "none",
		"acme/agent:1@sha256:" + digest:        "",
		"example.com:5000/a@sha256:" + digest:  "",
		"example.com:5000/a:1@sha256:" + "xyz": "tag",
	} {
		out := dettest.Run(t, circleAgentDetector(t, "azure_unpinned"), azureAgentInput(t, "container: '"+ref+"'\nsteps:\n- script: claude -p audit\n"))
		if got := strings.Join(azureEvidence(out, "ref_kind"), " "); got != want {
			t.Errorf("image %q: %q, want %q", ref, got, want)
		}
	}
	for ref, want := range map[string]string{
		"''": "none", "' '": "none", "refs/tags/": "none", "refs/heads/": "branch",
		strings.Repeat("a", 39): "branch", strings.Repeat("a", 41): "branch",
	} {
		source := "resources:\n  repositories:\n  - repository: shared\n    name: acme/templates\n    ref: " + ref + "\nsteps:\n- template: audit.yml@shared\n- script: claude -p audit\n"
		out := dettest.Run(t, circleAgentDetector(t, "azure_unpinned"), azureAgentInput(t, source))
		if got := strings.Join(azureEvidence(out, "ref_kind"), " "); got != want {
			t.Errorf("template ref %q: %q, want %q", ref, got, want)
		}
	}
}

// Names of variables and webhooks, the flag text and the reference may hold
// text of the repository and stay on the machine.
func TestAzureUploadFields(t *testing.T) {
	for id, want := range map[string][]string{
		"SCN-635": {"file", "job", "pr_trigger", "token_to_agent"},
		"SCN-636": {"file", "job", "kind", "ref_kind"},
	} {
		if diff := cmp.Diff(want, circleAgentPlan(t, id).UploadFields()); diff != "" {
			t.Errorf("%s: %s", id, diff)
		}
	}
}
