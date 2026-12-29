// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package doctor

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// TestRoundTripRunsThroughShell: a shell-form registration runs as the client runs it, and a line that
// the shell would expand or split is not run at all.
func TestRoundTripRunsThroughShell(t *testing.T) {
	// A script without an interpreter line starts only through a shell.
	script := filepath.Join(t.TempDir(), "secruna")
	write(t, script, []byte("cat >/dev/null\n"))
	if err := os.Chmod(script, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "ran")
	for _, tc := range []struct {
		name string
		reg  registration
		want string
	}{
		{"shell form", registration{argv: []string{script}, line: "'" + script + "'"}, StatusOK},
		{"exec form", registration{argv: []string{script}}, StatusFail},
		{"expansion", registration{argv: []string{script}, line: script + " $(touch " + marker + ")"}, StatusFail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trip, fault := roundTrips(t.Context(), Options{
				Home: t.TempDir(), Now: time.Now, NewNonce: func() string { return "fixture" }, RoundTripBudget: 5 * time.Second,
			}, Install{Client: "codex", Mode: "observe"}, map[string][]registration{"PreToolUse": {tc.reg}})
			if trip.Status != tc.want || fault.Status != tc.want {
				t.Errorf("round trip %+v, failure path %+v, want %s", trip, fault, tc.want)
			}
		})
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the expansion ran: %v", err)
	}
}

func TestShellPlain(t *testing.T) {
	for line, want := range map[string]bool{
		"/opt/secruna guard hook --home /h":            true,
		"'/opt/a $b;`c`\\/secruna' guard hook":         true,
		`"/opt/a b;c/secruna" guard hook`:              true,
		`"/opt/$b/secruna" guard hook`:                 false,
		"\"/opt/`b`/secruna\" guard hook":              false,
		`"/opt/\b/secruna" guard hook`:                 false,
		"/opt/$b/secruna guard hook":                   false,
		`/opt/a\b/secruna guard hook`:                  false,
		"/opt/secruna guard hook;true":                 false,
		"/opt/secruna guard hook&":                     false,
		"/opt/secruna guard hook>out":                  false,
		"/opt/secruna guard hook\ntrue":                false,
		"/opt/secruna guard hook --home ~":             false,
		"/opt/*/secruna guard hook":                    false,
		"/opt/secruna guard hook #":                    false,
		"/opt/{a,b}/secruna guard hook":                false,
		"'/opt/secruna guard hook":                     false,
		`'/opt/it'\''s/secruna' guard hook --home /h/`: false,
	} {
		if got := shellPlain(line); got != want {
			t.Errorf("shellPlain(%q) = %v, want %v", line, got, want)
		}
	}
}

// TestClientCommandPerPlatform: the exec form has no shell line, a shell form keeps its line, and on
// Windows Codex runs commandWindows and no POSIX shell takes part.
func TestClientCommandPerPlatform(t *testing.T) {
	const codexForm = `{"command":"'C:\\a\\secruna.exe' guard hook","commandWindows":"\"C:\\b c\\secruna.exe\" guard hook"}`
	for _, tc := range []struct {
		name, goos, client, handler string
		argv                        []string
		line                        string
	}{
		{"exec form", "linux", "codex", `{"command":"/opt/secruna","args":["guard","hook"]}`, []string{"/opt/secruna", "guard", "hook"}, ""},
		{"shell form", "darwin", "claude-code", `{"command":"'/opt/secruna' guard hook"}`, []string{"/opt/secruna", "guard", "hook"}, "'/opt/secruna' guard hook"},
		{"null args", "linux", "codex", `{"command":"/opt/secruna guard hook","args":null}`, []string{"/opt/secruna", "guard", "hook"}, "/opt/secruna guard hook"},
		{"commandWindows on Windows", "windows", "codex", codexForm, []string{`C:\b c\secruna.exe`, "guard", "hook"}, ""},
		{"commandWindows elsewhere", "linux", "codex", codexForm, []string{`C:\a\secruna.exe`, "guard", "hook"}, `'C:\a\secruna.exe' guard hook`},
		{"Cursor on Windows", "windows", "cursor", `{"command":"& 'C:\\a\\secruna.exe' guard hook"}`, []string{`C:\a\secruna.exe`, "guard", "hook"}, `& 'C:\a\secruna.exe' guard hook`},
		{"Cursor ignores Codex override", "windows", "cursor", codexForm, []string{`C:\a\secruna.exe`, "guard", "hook"}, `'C:\a\secruna.exe' guard hook`},
		{"Cursor args not assessed", "windows", "cursor", `{"command":"& 'C:\\a\\secruna.exe'", "args":["guard","hook"]}`, nil, ""},
		{"unreadable", "linux", "codex", `{"command":7}`, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var h map[string]json.RawMessage
			if err := json.Unmarshal([]byte(tc.handler), &h); err != nil {
				t.Fatal(err)
			}
			argv, line, ok := clientCommand(h, tc.goos, tc.client)
			if diff := cmp.Diff(tc.argv, argv); diff != "" || line != tc.line || ok != (tc.argv != nil) {
				t.Errorf("line %q, ok %v, argv (-want +got):\n%s", line, ok, diff)
			}
		})
	}
}

// TestRunnablePerPlatform: Windows reports no execute permission, so only other systems require it.
func TestRunnablePerPlatform(t *testing.T) {
	file := filepath.Join(t.TempDir(), "secruna.exe")
	write(t, file, []byte("MZ"))
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.Stat(filepath.Dir(file))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		info os.FileInfo
		goos string
		want bool
	}{
		{"file on Windows", info, "windows", true},
		{"file without the bit", info, "linux", false},
		{"directory on Windows", dir, "windows", false},
		{"directory", dir, "linux", false},
	} {
		if got := runnable(tc.info, tc.goos); got != tc.want {
			t.Errorf("%s: runnable = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestWindowsHookInvocation keeps PowerShell quoting and the native hook's exit code.
func TestWindowsHookInvocation(t *testing.T) {
	line := `& 'C:\Program Files\Secruna\secruna.exe' guard hook --client cursor`
	reg := registration{argv: []string{`C:\Program Files\Secruna\secruna.exe`, "guard", "hook", "--client", "cursor"}, line: line}
	want := []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", line + "; exit $LASTEXITCODE"}
	if diff := cmp.Diff(want, hookArgv(reg, "windows")); diff != "" {
		t.Errorf("PowerShell invocation (-want +got):\n%s", diff)
	}
	reg.line = ""
	if diff := cmp.Diff(reg.argv, hookArgv(reg, "windows")); diff != "" {
		t.Errorf("exec invocation (-want +got):\n%s", diff)
	}
}

func TestWindowsShellPlain(t *testing.T) {
	for _, tc := range []struct {
		line string
		want bool
	}{
		{"", true},
		{`& 'C:\Program Files\Secruna\secruna.exe' guard hook`, true},
		{`& 'C:\$literal\secruna.exe' guard hook`, true},
		{`'C:\Program Files\Secruna\secruna.exe' guard hook`, false},
		{`& 'C:\secruna.exe' guard hook; exit 0`, false},
		{`& 'C:\secruna.exe' guard hook $(Write-Output changed)`, false},
		{`& 'C:\secruna.exe' guard hook --home "$HOME"`, false},
		{`& 'C:\it''s\secruna.exe' guard hook`, false},
	} {
		if got := shellPlainFor(tc.line, "windows"); got != tc.want {
			t.Errorf("shellPlainFor(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}
	if shellPlainFor(`& '/opt/secruna' guard hook`, "linux") {
		t.Error("PowerShell call operator accepted as POSIX syntax")
	}
}
