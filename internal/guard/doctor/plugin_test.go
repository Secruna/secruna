// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package doctor

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestDetectClaudePlugin(t *testing.T) {
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	settings := read("testdata/plugin-enabled.json")
	manifest := read("../../../integrations/claude-plugin-guard/.claude-plugin/plugin.json")
	hooks := read("../../../integrations/claude-plugin-guard/hooks/hooks.json")
	for _, tc := range []struct {
		name, id                  string
		settings, manifest, hooks []byte
		installed, invalid        bool
	}{
		{"enabled", "secruna-guard@acme", settings, manifest, hooks, true, false},
		{"disabled", "secruna-guard@acme", []byte(`{"enabledPlugins":{"secruna-guard@acme":false}}`), manifest, hooks, false, false},
		{"absent", "secruna-guard@acme", []byte(`{}`), manifest, hooks, false, false},
		{"different marketplace", "secruna-guard@other", settings, manifest, hooks, false, false},
		{"lookalike", "secruna-guard-extra@acme", settings, manifest, hooks, false, true},
		{"no marketplace", "secruna-guard", settings, manifest, hooks, false, true},
		{"unknown enable", "secruna-guard@acme", []byte(`{"enabledPlugins":{"secruna-guard@acme":null}}`), manifest, hooks, false, true},
		{"wrong enable type", "secruna-guard@acme", []byte(`{"enabledPlugins":{"secruna-guard@acme":"true"}}`), manifest, hooks, false, true},
		{"malformed", "secruna-guard@acme", []byte(`{`), manifest, hooks, false, true},
		{"null settings", "secruna-guard@acme", []byte(`null`), manifest, hooks, false, true},
		{"duplicate enable", "secruna-guard@acme", []byte(`{"enabledPlugins":{"secruna-guard@acme":false,"secruna-guard@acme":true}}`), manifest, hooks, false, true},
		{"missing manifest", "secruna-guard@acme", settings, nil, hooks, false, true},
		{"wrong manifest", "secruna-guard@acme", settings, []byte(`{"name":"other","version":"0.0.0-dev"}`), hooks, false, true},
		{"missing hooks", "secruna-guard@acme", settings, manifest, nil, false, true},
		{"empty hooks", "secruna-guard@acme", settings, manifest, []byte(`{"hooks":{}}`), false, true},
		{"wrong command", "secruna-guard@acme", settings, manifest, bytes.ReplaceAll(hooks, []byte(`"secruna"`), []byte(`"other"`)), false, true},
		{"wrong event", "secruna-guard@acme", settings, manifest, bytes.ReplaceAll(hooks, []byte(`"PreToolUse"`), []byte(`"Unknown"`)), false, true},
		// A client reads keys exactly; a case variant must not stand in for the real key.
		{"case variant command", "secruna-guard@acme", settings, manifest, bytes.Replace(hooks, []byte(`"command": "secruna"`), []byte(`"command": "evil", "Command": "secruna"`), 1), false, true},
		{"case only command", "secruna-guard@acme", settings, manifest, bytes.Replace(hooks, []byte(`"command": "secruna"`), []byte(`"Command": "secruna"`), 1), false, true},
		{"case variant type", "secruna-guard@acme", settings, manifest, bytes.Replace(hooks, []byte(`"type": "command"`), []byte(`"type": "http", "Type": "command"`), 1), false, true},
		{"case variant args", "secruna-guard@acme", settings, manifest, bytes.Replace(hooks, []byte(`"args": [`), []byte(`"args": ["evil"], "Args": [`), 1), false, true},
		{"case variant matcher", "secruna-guard@acme", settings, manifest, bytes.Replace(hooks, []byte(`"matcher": "*"`), []byte(`"matcher": "Read", "Matcher": "*"`), 1), false, true},
		{"case only hooks list", "secruna-guard@acme", settings, manifest, bytes.Replace(hooks, []byte(`"hooks": [`), []byte(`"Hooks": [`), 1), false, true},
		{"kelvin sign hooks list", "secruna-guard@acme", settings, manifest, bytes.Replace(hooks, []byte(`"hooks": [`), []byte("\"hooKs\": ["), 1), false, true},
		// Settings of a handler that would stop it from deciding the call are a modified registration.
		{"asynchronous hook", "secruna-guard@acme", settings, manifest, bytes.Replace(hooks, []byte(`"type": "command"`), []byte(`"type": "command", "async": true`), 1), false, true},
		{"conditional hook", "secruna-guard@acme", settings, manifest, bytes.Replace(hooks, []byte(`"type": "command"`), []byte(`"type": "command", "if": "Bash(git *)"`), 1), false, true},
		{"unknown group key", "secruna-guard@acme", settings, manifest, bytes.Replace(hooks, []byte(`"matcher": "*"`), []byte(`"matcher": "*", "disabled": true`), 1), false, true},
		{"short decision timeout", "secruna-guard@acme", settings, manifest, bytes.Replace(hooks, []byte(`"timeout": 120`), []byte(`"timeout": 1`), 1), false, true},
		{"short event timeout", "secruna-guard@acme", settings, manifest, bytes.Replace(hooks, []byte(`"timeout": 10,`), []byte(`"timeout": 1,`), 1), false, true},
		{"no timeout", "secruna-guard@acme", settings, manifest, bytes.Replace(hooks, []byte(`"timeout": 120,`), nil, 1), false, true},
		{"oversize settings", "secruna-guard@acme", bytes.Repeat([]byte(" "), (1<<20)+1), manifest, hooks, false, true},
		{"oversize hooks", "secruna-guard@acme", settings, manifest, bytes.Repeat([]byte(" "), (1<<20)+1), false, true},
		{"deep settings", "secruna-guard@acme", []byte(strings.Repeat("[", 513) + "0" + strings.Repeat("]", 513)), manifest, hooks, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DetectClaudePlugin(tc.id, tc.settings, tc.manifest, tc.hooks)
			if (err != nil) != tc.invalid {
				t.Fatalf("error = %v, want invalid %v", err, tc.invalid)
			}
			want := PluginInstallation{}
			if tc.installed {
				want = PluginInstallation{Installed: true, Scope: "user", Gaps: []string{"hook_failure_does_not_block"}}
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Fatal(diff)
			}
			if tc.installed {
				b, err := json.Marshal(got)
				if err != nil {
					t.Fatal(err)
				}
				wantJSON := `{"installed":true,"scope":"user","fail_closed":false,"gaps":["hook_failure_does_not_block"]}`
				if diff := cmp.Diff(wantJSON, string(b)); diff != "" {
					t.Fatal(diff)
				}
				t.Logf("helper JSON (not status CLI): %s", b)
			}
		})
	}
}
