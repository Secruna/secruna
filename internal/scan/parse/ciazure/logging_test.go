// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ciazure_test

import (
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
)

func TestLoggingFacts(t *testing.T) {
	for _, tc := range []struct{ field, yaml, want string }{
		{"commands_restricted", "target: {commands: restricted}", "true"},
		{"commands_restricted", "target: {commands: any}", "false"},
		{"commands_restricted", "target: host", "false"},
		{"commands_restricted", "target: {commands: '${{ parameters.mode }}'}", "<unknown:input_unparsed>"},
		{"commands_restricted", "target: []", "<unknown:input_unparsed>"},
		{"persist_credentials", "persistCredentials: true", "true"},
		{"persist_credentials", "persistCredentials: false", "false"},
		{"persist_credentials", "persistCredentials: $(persist)", "<unknown:input_unparsed>"},
	} {
		t.Run(tc.yaml, func(t *testing.T) {
			p := run("steps:\n- checkout: self\n  "+tc.yaml+"\n", nil)
			n := first(t, p, model.KindCIStep)
			if got := at(n, tc.field); got != tc.want {
				t.Fatalf("%s = %s, want %s", tc.field, got, tc.want)
			}
		})
	}
}

// The inline script of a task runs only in its inline mode; the fact is absent
// when the task runs the inline script.
func TestTaskScriptSource(t *testing.T) {
	const absent = "<missing>"
	for _, tc := range []struct{ task, inputs, want string }{
		{"Bash@3", "{targetType: inline, script: a}", absent},
		{"Bash@3", "{targetType: INLINE, filePath: b.sh, script: a}", absent},
		{"Bash@3", "{script: a}", absent},
		{"Bash@3", "{targetType: filePath, filePath: b.sh, script: a}", "true"},
		{"PowerShell@2", "{filePath: b.ps1, script: a}", "true"},
		{"Bash@3", "{targetType: '${{ parameters.mode }}', script: a}", "<unknown:input_unparsed>"},
		{"Bash@3", "{targetType: [], script: a}", "<unknown:input_unparsed>"},
		{"AzureCLI@2", "{scriptLocation: inlineScript, script: b, inlineScript: a}", absent},
		{"AzureCLI@2", "{scriptLocation: scriptPath, inlineScript: a}", "true"},
		{"AzureCLI@2", "{scriptPath: b.sh, inlineScript: a}", "true"},
		{"CmdLine@2", "{targetType: filePath, script: a}", absent},
	} {
		t.Run(tc.task+" "+tc.inputs, func(t *testing.T) {
			p := run("steps:\n- task: "+tc.task+"\n  inputs: "+tc.inputs+"\n", nil)
			n := first(t, p, model.KindCIStep)
			if got := at(n, "script_from_file"); got != tc.want {
				t.Errorf("script_from_file = %s, want %s", got, tc.want)
			}
			if got := at(n, "script"); got != `"a"` {
				t.Errorf("script = %s", got)
			}
		})
	}
}
