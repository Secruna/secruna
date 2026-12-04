// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sarifupload

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// The mode actions-off guards every push of live.sh: the corpus fixture holds
// a deliberately vulnerable workflow (pull_request_target, contents: write),
// so it may reach the public test repository only while GitHub Actions is
// disabled there. Only an explicit "enabled": false passes; Actions enabled is
// the negative control and exits 1; anything absent or unparsable exits 2.
func TestActionsOff(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		file     string
		wantCode int
		wantOut  string
	}{
		{
			name:     "Actions disabled passes",
			file:     "testdata/actions-disabled.json",
			wantCode: kit.ExitClean,
			wantOut:  "sarifupload: actions-off: GitHub Actions is disabled on the test repository\n",
		},
		{
			name:     "Actions enabled (negative control)",
			file:     "testdata/actions-enabled.json",
			wantCode: kit.ExitViolation,
			wantOut:  "sarifupload: actions-off: GitHub Actions is enabled on the test repository: the fixture's workflow would be live; refusing to push\n",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			code, stdout, stderr := runMain(t, "actions-off", "-permissions", test.file)
			if code != test.wantCode || stdout != test.wantOut {
				t.Errorf("actions-off %s = %d\nstdout: %q\nstderr: %q\nwant %d and stdout %q", test.file, code, stdout, stderr, test.wantCode, test.wantOut)
			}
		})
	}
}

// Answers that do not say "enabled": false never pass.
func TestActionsOffFailsClosed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		content  string
		wantCode int
	}{
		{name: "enabled true", content: `{"enabled":true,"allowed_actions":"selected"}`, wantCode: kit.ExitViolation},
		{name: "enabled missing", content: `{"allowed_actions":"all"}`, wantCode: kit.ExitCannotRun},
		{name: "enabled null", content: `{"enabled":null}`, wantCode: kit.ExitCannotRun},
		{name: "enabled a string", content: `{"enabled":"false"}`, wantCode: kit.ExitCannotRun},
		{name: "error answer", content: `{"message":"Resource not accessible by personal access token","status":"403"}`, wantCode: kit.ExitCannotRun},
		{name: "not JSON", content: `<html>rate limited</html>`, wantCode: kit.ExitCannotRun},
		{name: "empty file", content: ``, wantCode: kit.ExitCannotRun},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), "permissions.json")
			if err := os.WriteFile(path, []byte(test.content), 0o600); err != nil {
				t.Fatal(err)
			}

			code, stdout, stderr := runMain(t, "actions-off", "-permissions", path)
			if code != test.wantCode || strings.Contains(stdout, "is disabled") {
				t.Errorf("actions-off over %s = %d, want %d and no pass line\nstdout: %q\nstderr: %q", test.content, code, test.wantCode, stdout, stderr)
			}
		})
	}
}

// Absent or unparsable arguments of the mode fail closed with exit 2.
func TestActionsOffArguments(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		{"actions-off"},
		{"actions-off", "-permissions", "testdata/absent.json"},
		{"actions-off", "-permissions", "testdata/actions-disabled.json", "extra"},
		{"actions-off", "-permissions", "testdata/actions-disabled.json", "-allow-enabled"},
	} {
		code, stdout, _ := runMain(t, args...)
		if code != kit.ExitCannotRun || strings.Contains(stdout, "is disabled") {
			t.Errorf("%v = %d, stdout %q; want %d and no pass line", args, code, stdout, kit.ExitCannotRun)
		}
	}
}
