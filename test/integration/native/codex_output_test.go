// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package native

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCodexOutput uses synthetic checker responses, not evidence from a released
// client. Only the aggregate decision is authoritative; nested matches cannot
// replace it, and an unsuccessful process cannot supply a passing result.
func TestCodexOutput(t *testing.T) {
	for _, tc := range []struct {
		name, output, want string
		exit               string
	}{
		{"forbidden", `{"decision":"forbidden","matchedRules":[]}`, "forbidden", "0"},
		{"allow", `{"decision":"allow","matchedRules":[]}`, "allow", "0"},
		{"prompt", `{"decision":"prompt","matchedRules":[]}`, "prompt", "0"},
		{"no match", `{"matchedRules":[]}`, "none", "0"},
		{"aggregate wins", `{"decision":"allow","matchedRules":[{"decision":"forbidden"}]}`, "allow", "0"},
		{"nested only", `{"matchedRules":[{"decision":"forbidden"}]}`, "", "0"},
		{"empty object", `{}`, "", "0"},
		{"null", `null`, "", "0"},
		{"array", `[]`, "", "0"},
		{"error object", `{"error":"unavailable"}`, "", "0"},
		{"unknown decision", `{"decision":"unknown","matchedRules":[]}`, "", "0"},
		{"null decision", `{"decision":null,"matchedRules":[]}`, "", "0"},
		{"missing matches", `{"decision":"forbidden"}`, "", "0"},
		{"null matches", `{"decision":"forbidden","matchedRules":null}`, "", "0"},
		{"wrong matches type", `{"decision":"forbidden","matchedRules":{}}`, "", "0"},
		{"trailing document", `{"decision":"forbidden","matchedRules":[]} {}`, "", "0"},
		{"nonzero exit", `{"decision":"forbidden","matchedRules":[]}`, "", "7"},
		{"oversized", `{"decision":"forbidden","matchedRules":[],"padding":"` + strings.Repeat("x", 1<<20) + `"}`, "", "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := filepath.Join(t.TempDir(), "codex")
			script := "#!/bin/sh\nprintf '%s\\n' " + shellQuote(tc.output) + "\nexit " + tc.exit + "\n"
			if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			got, err := codexDecision(t.Context(), bin, "unused.rules", []string{"git", "status"})
			if got != tc.want || (err != nil) != (tc.want == "") {
				t.Errorf("decision=%q error=%v, want %q (error=%t)", got, err, tc.want, tc.want == "")
			}
		})
	}
}
