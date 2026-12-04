// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claudecode

import (
	"reflect"
	"slices"
	"testing"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

// monitorAction decodes and normalises a Claude Code payload of tool with input.
func monitorAction(t *testing.T, event, tool, input string) (action.Action, error) {
	t.Helper()
	p, err := Decode(event, []byte(`{"cwd":"/work/acme","tool_name":"`+tool+`","tool_input":`+input+`}`), Options{})
	if err != nil {
		t.Fatal(err)
	}
	return p.Action(testEnv(p.CWD))
}

// TestMonitorCommandClassified: the command of Monitor is classified like Bash and the kind
// stays other (guard-classification §3.1), so path and host rules see what the command
// reads and reaches. The shell member stays absent: §2.1 allows it for kind shell only.
func TestMonitorCommandClassified(t *testing.T) {
	t.Parallel()
	for _, event := range []string{EventPreToolUse, EventPostToolUse, EventPostToolUseFailure} {
		for _, tc := range []struct {
			name, command, path, host string
			unresolved                bool
		}{
			{"watch", "tail -f build.log", "", "", false},
			{"credential read", "cat < ~/.aws/credentials", "/home/alice/.aws/credentials", "", false},
			{"outbound", "curl -s https://example.com/status", "", "example.com", false},
			{"unparsable", "echo $(", "", "", true},
		} {
			t.Run(event+"/"+tc.name, func(t *testing.T) {
				input := `{"command":"` + tc.command + `","description":"watch"}`
				a, err := monitorAction(t, event, "Monitor", input)
				if err != nil {
					t.Fatal(err)
				}
				bash, err := monitorAction(t, event, "Bash", input)
				if err != nil {
					t.Fatal(err)
				}
				if a.Kind != "other" || a.NativeTool != "Monitor" || a.Shell != nil {
					t.Fatalf("kind %q, native tool %q, shell %+v; want other, Monitor and no shell", a.Kind, a.NativeTool, a.Shell)
				}
				if !reflect.DeepEqual(a.Paths, bash.Paths) || !reflect.DeepEqual(a.Hosts, bash.Hosts) || a.PathsUnresolved != bash.PathsUnresolved {
					t.Errorf("Monitor %+v %+v %v differs from Bash %+v %+v %v", a.Paths, a.Hosts, a.PathsUnresolved, bash.Paths, bash.Hosts, bash.PathsUnresolved)
				}
				if tc.path != "" && !slices.ContainsFunc(a.Paths, func(p schema.PathRef) bool { return p.Path == tc.path }) {
					t.Errorf("paths %+v; want %s", a.Paths, tc.path)
				}
				if tc.host != "" && !slices.ContainsFunc(a.Hosts, func(h schema.HostRef) bool { return h.Host == tc.host }) {
					t.Errorf("hosts %+v; want %s", a.Hosts, tc.host)
				}
				if a.PathsUnresolved != tc.unresolved {
					t.Errorf("paths_unresolved %v, want %v", a.PathsUnresolved, tc.unresolved)
				}
				if err := action.Validate(a); err != nil {
					t.Fatal(err)
				}
				hash, err := action.InputSHA256([]byte(input))
				if err != nil || hash != a.InputSHA256 {
					t.Errorf("input hash %q, want %q (%v)", a.InputSHA256, hash, err)
				}
				fp, err := action.Fingerprint(a)
				if err != nil || fp != a.Fingerprint {
					t.Errorf("fingerprint %q, want %q (%v)", a.Fingerprint, fp, err)
				}
			})
		}
	}
}

// TestMonitorFailsClosed: a Monitor input whose command cannot be classified gives no Action.
func TestMonitorFailsClosed(t *testing.T) {
	t.Parallel()
	for _, input := range []string{`{}`, `{"command":null}`, `{"command":42}`, `{"command":["ls"]}`, `{"description":"watch"}`} {
		a, err := monitorAction(t, EventPreToolUse, "Monitor", input)
		if err == nil || a.Kind != "" {
			t.Errorf("input %s: kind %q, error %v; want no Action and error", input, a.Kind, err)
		}
	}
}
