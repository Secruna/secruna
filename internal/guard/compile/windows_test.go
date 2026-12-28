// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile_test

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/guard/compile"

	"github.com/google/go-cmp/cmp"
)

const (
	winBinary = `C:\Users\Alice\AppData\Local\Programs\Secruna\secruna.exe`
	winHome   = `C:\Users\Alice\.secruna`
)

// hookValue decodes the registration of event from elements.
func hookValue(t *testing.T, elements []compile.ClaudeElement, event string) []map[string]any {
	t.Helper()
	for _, e := range elements {
		if len(e.Path) == 2 && e.Path[0] == "hooks" && e.Path[1] == event {
			var v []map[string]any
			if err := json.Unmarshal(e.Value, &v); err != nil {
				t.Fatal(err)
			}
			return v
		}
	}
	t.Fatalf("no registration for %s", event)
	return nil
}

// TestWindowsCodexCommandWindows: on Windows the Codex registration carries commandWindows with
// the double-quoted absolute path (guard-runtime §16, codex notes §3.1); the
// marker recognises it; on macOS and Linux no commandWindows is written.
func TestWindowsCodexCommandWindows(t *testing.T) {
	c, o := codexFixture(t)
	o.OS, o.Scope, o.UserHome, o.StateHome, o.BinaryPath = "windows", "user", `C:\Users\Alice`, winHome, winBinary
	p, err := compile.Codex(c, o)
	if err != nil {
		t.Fatal(err)
	}
	hook := hookValue(t, p.Files[0].JSON, "PreToolUse")[0]["hooks"].([]any)[0].(map[string]any)
	want := `"` + winBinary + `" guard hook --client codex --event PreToolUse --home "` + winHome + `"`
	if diff := cmp.Diff(want, hook["commandWindows"]); diff != "" {
		t.Errorf("commandWindows (-want +got):\n%s", diff)
	}
	if s, _ := hook["commandWindows"].(string); !apply.MatchesMarker(s) {
		t.Errorf("the marker does not recognise %q", s)
	}
	raw, _ := json.Marshal(map[string]any{"hooks": []any{hook}})
	if !apply.OwnedHookGroup(raw) {
		t.Errorf("the Windows group is not recognised as Guard's: %s", raw)
	}

	c, o = codexFixture(t)
	p, err = compile.Codex(c, o)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := hookValue(t, p.Files[0].JSON, "PreToolUse")[0]["hooks"].([]any)[0].(map[string]any)["commandWindows"]; ok {
		t.Errorf("commandWindows %v written for %s", v, o.OS)
	}
}

// TestWindowsCodexUnquotablePaths: double quotes do not stop cmd.exe from expanding %VAR%,
// so a Windows path with a percent sign or a quote refuses the plan.
func TestWindowsCodexUnquotablePaths(t *testing.T) {
	for _, dir := range []string{`C:\Users\%USERNAME%`, `C:\Users\100%`, `C:\Users\a"b`, `C:\Users\a'b`} {
		for name, change := range map[string]func(*compile.CodexOptions){
			"binary": func(o *compile.CodexOptions) { o.BinaryPath = dir + `\secruna.exe` },
			"home":   func(o *compile.CodexOptions) { o.StateHome = dir + `\.secruna` },
		} {
			c, o := codexFixture(t)
			o.OS, o.Scope, o.UserHome, o.StateHome, o.BinaryPath = "windows", "user", `C:\Users\Alice`, winHome, winBinary
			change(&o)
			if p, err := compile.Codex(c, o); !errors.Is(err, compile.ErrInput) || len(p.Files) != 0 {
				t.Errorf("%s under %s: files %v, error %v", name, dir, p.Files, err)
			}
		}
	}
}

// TestWindowsCursorPowerShell: Cursor runs hook commands through PowerShell on Windows, so the
// command is the call operator and a single-quoted absolute path (guard-runtime §16).
func TestWindowsCursorPowerShell(t *testing.T) {
	c, o := cursorFixture(t, "enforce", "user")
	o.OS, o.UserHome, o.StateHome, o.BinaryPath = "windows", `C:\Users\Alice`, winHome, winBinary
	p := mustCursor(t, c, o)
	got := hookValue(t, p.Hooks.Elements, "beforeShellExecution")[0]["command"]
	want := `& '` + winBinary + `' guard hook --client cursor --event beforeShellExecution --home '` + winHome + `'`
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("command (-want +got):\n%s", diff)
	}
	raw, _ := json.Marshal(map[string]any{"command": got, "timeout": 120})
	if !apply.OwnedCursorEntry(raw) {
		t.Errorf("the Windows entry is not recognised as Guard's: %s", raw)
	}
	o.BinaryPath = `C:\Users\Alice's\secruna.exe`
	if _, err := compile.Cursor(c, o); err == nil {
		t.Error("a path with a single quote was accepted for PowerShell")
	}
}

// TestWindowsCursorCLIGlobs: on Windows the Cursor CLI denies carry home globs as
// absolute drive paths with forward slashes, without "~" or a back slash. No real
// client has confirmed that form, so the plan says so; other systems get no such note.
func TestWindowsCursorCLIGlobs(t *testing.T) {
	const note = "path patterns with a Windows drive are not verified on a real Cursor CLI; the hook decides the same paths"
	c, o := cursorFixture(t, "enforce", "user")
	if got := cursorNotes(mustCursor(t, c, o), "native"); slices.Contains(got, note) {
		t.Errorf("Windows note on %s", o.OS)
	}
	o.OS, o.UserHome, o.StateHome, o.BinaryPath = "windows", `C:\Users\Alice`, winHome, winBinary
	p := mustCursor(t, c, o)
	deny := cliDeny(t, p)
	for _, want := range []string{"Read(C:/Users/Alice/.ssh/**)", "Write(C:/Users/Alice/.ssh/**)", "Write(C:/Users/Alice/.secruna/**)", "Read(**/.env)"} {
		if !slices.Contains(deny, want) {
			t.Errorf("missing %s in %v", want, deny)
		}
	}
	for _, d := range deny {
		if strings.ContainsAny(d, `~\`) {
			t.Errorf("entry with a tilde or a back slash: %s", d)
		}
	}
	if got := cursorNotes(p, "native"); !slices.Contains(got, note) {
		t.Errorf("no note on the unverified Windows form: %v", got)
	}
}

// TestWindowsCursorTypographicQuotes: PowerShell also ends a single-quoted string at U+2018,
// U+2019, U+201A and U+201B, so each one in a path is doubled, which PowerShell reads back as
// the character itself; the path cannot leave the quoted string.
func TestWindowsCursorTypographicQuotes(t *testing.T) {
	for _, q := range []string{"\u2018", "\u2019", "\u201a", "\u201b"} {
		c, o := cursorFixture(t, "enforce", "user")
		o.OS, o.UserHome, o.BinaryPath = "windows", `C:\Users\O`+q+`Brien`, `C:\Users\O`+q+`Brien\secruna.exe`
		o.StateHome = o.UserHome + `\.secruna`
		p := mustCursor(t, c, o)
		got := hookValue(t, p.Hooks.Elements, "preToolUse")[0]["command"]
		want := `& 'C:\Users\O` + q + q + `Brien\secruna.exe' guard hook --client cursor --event preToolUse --home 'C:\Users\O` + q + q + `Brien\.secruna'`
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("U+%04X command (-want +got):\n%s", []rune(q)[0], diff)
		}
		raw, _ := json.Marshal(map[string]any{"command": got, "timeout": 120})
		if !apply.OwnedCursorEntry(raw) {
			t.Errorf("U+%04X entry is not recognised as Guard's: %s", []rune(q)[0], raw)
		}
	}
}

// TestWindowsClaudeExecForm: Claude Code gets the exec form (command plus args) with the
// absolute path of a real .exe; any other binary path refuses the plan on Windows ([R-10]).
func TestWindowsClaudeExecForm(t *testing.T) {
	c, _ := codexFixture(t)
	o := compile.ClaudeOptions{OS: "windows", Scope: "user", UserHome: `C:\Users\Alice`, BinaryPath: winBinary, StateHome: winHome}
	scopes, err := os.ReadFile("testdata/claude-code/scopes.json")
	if err != nil || json.Unmarshal(scopes, &o.BuiltinScopes) != nil {
		t.Fatalf("scopes: %v", err)
	}
	p, err := compile.ClaudeCode(c, o)
	if err != nil {
		t.Fatal(err)
	}
	h := hookValue(t, p.Elements, "PreToolUse")[0]["hooks"].([]any)[0].(map[string]any)
	if h["command"] != winBinary {
		t.Errorf("command %v, want %s", h["command"], winBinary)
	}
	wantArgs := []any{"guard", "hook", "--client", "claude-code", "--event", "PreToolUse", "--home", winHome}
	if diff := cmp.Diff(wantArgs, h["args"]); diff != "" {
		t.Errorf("args (-want +got):\n%s", diff)
	}
	for _, bin := range []string{`C:\Tools\secruna`, `C:\Tools\secruna.cmd`, `C:\Tools\secruna.ps1`} {
		o.BinaryPath = bin
		if _, err := compile.ClaudeCode(c, o); err == nil {
			t.Errorf("%s accepted: exec form needs a real .exe", bin)
		}
	}
}
