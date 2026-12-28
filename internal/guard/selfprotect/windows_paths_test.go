// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/guard/adapters/claudecode"
	"github.com/secruna/secruna/internal/guard/adapters/cursor"
	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

// A Windows machine (guard-runtime §16), evaluated on any host: the paths are pure strings.
const (
	winHome = `C:\Users\me`
	winRepo = `C:\Users\me\src\acme-app`
)

func winHost() selfprotect.Host {
	return selfprotect.Host{
		OS: "windows", Home: winHome, GuardHome: winHome + `\.secruna`,
		Binary: []string{winHome + `\AppData\Local\Programs\Secruna\secruna.exe`},
	}
}

// winDecide evaluates a Read of path sent by client on the Windows machine.
func winDecide(t *testing.T, p *compile.EffectivePolicy, client, path string) schema.Decision {
	t.Helper()
	return winDecideTool(t, p, client, "Read", map[string]string{"file_path": path})
}

// winDecideTool evaluates a call of tool with input sent by client on the Windows machine.
func winDecideTool(t *testing.T, p *compile.EffectivePolicy, client, tool string, input map[string]string) schema.Decision {
	t.Helper()
	doc := map[string]any{"cwd": winRepo, "tool_name": tool, "tool_input": input, "tool_use_id": "u"}
	env := action.Env{OS: "windows", Home: winHome, Mode: "interactive", ModeSource: "default", Time: &schema.ActionTime{Local: "2026-11-28T10:00:00", Weekday: "sat"}}
	var a action.Action
	var err error
	if client == claudecode.Client {
		doc["session_id"], doc["transcript_path"], doc["hook_event_name"] = "s", "t", "PreToolUse"
		raw, _ := json.Marshal(doc)
		var pl claudecode.Payload
		if pl, err = claudecode.Decode("PreToolUse", raw, claudecode.Options{}); err == nil {
			a, err = pl.Action(env)
		}
	} else {
		doc["conversation_id"], doc["generation_id"], doc["cursor_version"] = "c", "g", "3.21.18"
		doc["hook_event_name"], doc["workspace_roots"] = "preToolUse", []string{winRepo}
		raw, _ := json.Marshal(doc)
		var pl cursor.Payload
		if pl, err = cursor.Decode("preToolUse", bytes.NewReader(raw)); err == nil {
			a, err = pl.Action(env)
		}
	}
	if err != nil {
		t.Fatalf("%s: %v", client, err)
	}
	paths := action.PathContext{OS: "windows", Home: winHome, Cwd: a.CWD}
	scopes, err := p.Bind(paths, a.WorkspaceRoots)
	if err != nil {
		t.Fatalf("Bind: %v", err)
	}
	s := policy.Subject{Action: &a}
	selfprotect.MarkOperands(&s, paths, scopes)
	return p.Compiled.Evaluate(s)
}

// credentialVariants returns base (a backslash path) in every slash direction (all backslashes,
// all slashes, alternating) crossed with every letter case (as written, lower, upper, the
// file name capitalised), plus a form that climbs out of the workspace with "..".
func credentialVariants(base string) []string {
	var out []string
	for _, slashes := range []func(string) string{
		func(s string) string { return s },
		func(s string) string { return strings.ReplaceAll(s, `\`, "/") },
		func(s string) string {
			n := 0
			return strings.Map(func(r rune) rune {
				if r != '\\' {
					return r
				}
				n++
				if n%2 == 0 {
					return '/'
				}
				return r
			}, s)
		},
	} {
		for _, letters := range []func(string) string{
			func(s string) string { return s },
			strings.ToLower,
			strings.ToUpper,
			func(s string) string { return strings.Replace(s, "credentials", "Credentials", 1) },
		} {
			out = append(out, slashes(letters(base)))
		}
	}
	return append(out, winRepo+`\..\..\.aws\credentials`)
}

// TestWindowsCredentialPathBlocked (US-3.6 row 3, FR-3.13, NFR-3.7): a read
// of C:\Users\me\.aws\credentials is blocked by builtin/secrets-read in every slash direction and
// letter case, and a neighbour outside the credential store is not.
func TestWindowsCredentialPathBlocked(t *testing.T) {
	t.Parallel()
	p, err := compile.Effective(compile.EffectiveInputs{Host: winHost(), Docs: []policy.Input{user(enforcePolicy)}, Today: "2026-11-28", Options: compileOptions()})
	if err != nil {
		t.Fatalf("Effective: %v", err)
	}
	for _, path := range credentialVariants(`C:\Users\me\.aws\credentials`) {
		for _, client := range []string{claudecode.Client, cursor.Client} {
			t.Run(client+"/"+path, func(t *testing.T) { // not parallel: Bind sets the scopes of p
				d := winDecide(t, p, client, path)
				if d.Decision != "blocked" || d.RuleID != "builtin/secrets-read" || !d.Enforced {
					t.Errorf("decision %s by %q (enforced %v), want blocked by builtin/secrets-read", d.Decision, d.RuleID, d.Enforced)
				}
			})
		}
	}
	if d := winDecide(t, p, claudecode.Client, winRepo+`\README.md`); d.Decision == "blocked" {
		t.Errorf("a workspace file was blocked by %q", d.RuleID)
	}
}

// TestWindowsCredentialPathAliases (FR-3.13, NFR-3.7): other Windows spellings of the same credentials file. The
// verbatim prefix and a short name, trailing dot or trailing space of the file name are blocked by
// builtin/secrets-read. The other forms are a known gap: they are not recognised as the credential store, and this
// policy asks for them only because they lie outside the workspace. The test fails if one of them is allowed.
func TestWindowsCredentialPathAliases(t *testing.T) {
	t.Parallel()
	p, err := compile.Effective(compile.EffectiveInputs{Host: winHost(), Docs: []policy.Input{user(enforcePolicy)}, Today: "2026-11-28", Options: compileOptions()})
	if err != nil {
		t.Fatalf("Effective: %v", err)
	}
	for _, c := range []struct {
		name, path string
		blocked    bool
	}{
		{"verbatim prefix", `\\?\C:\Users\me\.aws\credentials`, true},
		{"verbatim prefix with slashes", `//?/C:/Users/me/.aws/credentials`, true},
		{"trailing dot", `C:\Users\me\.aws\credentials.`, true},
		{"trailing space", `C:\Users\me\.aws\credentials `, true},
		{"short file name", `C:\Users\me\.aws\CREDEN~1`, true},
		{"device prefix", `\\.\C:\Users\me\.aws\credentials`, false},
		{"root-relative", `\Users\me\.aws\credentials`, false},
		{"UNC to this machine", `\\localhost\C$\Users\me\.aws\credentials`, false},
		{"verbatim UNC", `\\?\UNC\localhost\C$\Users\me\.aws\credentials`, false},
		{"trailing dot of the directory", `C:\Users\me\.aws.\credentials`, false},
		{"short directory name", `C:\Users\me\AWS~1\credentials`, false},
		{"alternate data stream", `C:\Users\me\.aws\credentials::$DATA`, false},
	} {
		for _, client := range []string{claudecode.Client, cursor.Client} {
			t.Run(client+"/"+c.name, func(t *testing.T) { // not parallel: Bind sets the scopes of p
				d := winDecide(t, p, client, c.path)
				switch {
				case d.Decision == "blocked" && d.RuleID == "builtin/secrets-read" && d.Enforced:
				case !c.blocked && d.Decision == "ask":
				default:
					t.Errorf("%s: decision %s by %q (enforced %v), want blocked by builtin/secrets-read (ask accepted: %t)", c.path, d.Decision, d.RuleID, d.Enforced, !c.blocked)
				}
			})
		}
	}
}

// TestWindowsKeyFileShellReadBlocked (guard-runtime §16, §14.2, SEC-35): a Bash read of the device key
// below the Windows Guard home is blocked whether the command names it with forward slashes, the form a
// POSIX shell keeps, in any letter case, or as a quoted backslash path. Every form is decided by
// builtin/guard-files-read-state: cat and head are on the read-only list, so the operand pass exempts them
// from builtin/guard-state and the quoted backslash form is blocked through the path reference it adds.
func TestWindowsKeyFileShellReadBlocked(t *testing.T) {
	t.Parallel()
	p, err := compile.Effective(compile.EffectiveInputs{Host: winHost(), Docs: []policy.Input{user(enforcePolicy)}, Today: "2026-11-28", Options: compileOptions()})
	if err != nil {
		t.Fatalf("Effective: %v", err)
	}
	for _, c := range []struct{ command, rule string }{
		{"cat C:/Users/me/.secruna/control/device.key", "builtin/guard-files-read-state"},
		{"head -c 200 c:/users/ME/.Secruna/Control/device.key", "builtin/guard-files-read-state"},
		{"cat C:/Users/me/src/acme-app/../../.secruna/control/device.key", "builtin/guard-files-read-state"},
		{`cat 'C:\Users\me\.secruna\control\device.key'`, "builtin/guard-files-read-state"},
	} {
		t.Run(c.command, func(t *testing.T) { // not parallel: Bind sets the scopes of p
			d := winDecideTool(t, p, claudecode.Client, "Bash", map[string]string{"command": c.command})
			if d.Decision != "blocked" || d.RuleID != c.rule || !d.Enforced {
				t.Errorf("decision %s by %q (enforced %v), want blocked by %s", d.Decision, d.RuleID, d.Enforced, c.rule)
			}
		})
	}
}

// TestWindowsAgentRunner: a client started through a package runner or as its installed script
// is matched in a PowerShell command too, which the pass splits itself.
func TestWindowsAgentRunner(t *testing.T) {
	t.Parallel()
	e := newEvaluator(t)
	for command, want := range map[string]string{
		`npx.cmd @anthropic-ai/claude-code --dangerously-skip-permissions`:                         "blocked",
		`node C:\npm\node_modules\@anthropic-ai\claude-code\cli.js --dangerously-skip-permissions`: "blocked",
		`npm install --force @anthropic-ai/claude-code`:                                            "",
	} {
		d, _ := e.shell(t, "windows", "powershell", "interactive", command)
		if (d.Decision == "blocked" && d.RuleID == "builtin/unguarded-agent") != (want == "blocked") {
			t.Errorf("%s: %s by %s", command, d.Decision, d.RuleID)
		}
	}
}

// TestWindowsGlobCharactersAreText: a Windows directory whose name holds "{", "}", "[" or "]"
// is protected under that name and is not read as a pattern, in the scope guard, in the globs
// of builtin/guard-files-read-state and in the program paths of builtin/guard-commands. The
// device's own normalisation refuses "[", "{" and "}", so the names come from another resolver.
func TestWindowsGlobCharactersAreText(t *testing.T) {
	t.Parallel()
	lower := func(p string) string { return strings.ToLower(strings.ReplaceAll(p, `\`, "/")) }
	for _, tc := range []struct{ profile, program, neighbour string }{
		{`C:\Users\{x,y}`, `c:/users/\{x,y\}/bin/sx.exe`, `C:\Users\x`},
		{`C:\Users\[me] {x`, `c:/users/\[me\] \{x/bin/sx.exe`, `C:\Users\m {x`},
		{`C:\Users\a]b}`, `c:/users/a\]b\}/bin/sx.exe`, `C:\Users\ab`},
	} {
		h, err := selfprotect.DeviceHost("windows", tc.profile, tc.profile+`\.secruna`, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := selfprotect.Protected(h); err == nil {
			t.Errorf("%s: the device's normalisation accepts a bracket or a brace", tc.profile)
		}
		h.Resolve = func(p string) (string, bool) { return lower(p), true }
		h.Binary = []string{tc.profile + `\bin\sx.exe`}
		h.Files = []string{tc.profile + `\{a}\{b\settings.json`}
		globs, err := selfprotect.Protected(h)
		if err != nil {
			t.Fatalf("%s: %v", tc.profile, err)
		}
		ctx := action.PathContext{OS: "windows", Home: `C:\Users\dev`, Cwd: winRepo}
		scopes, err := action.NewScopes(ctx, []string{winRepo}, globs)
		if err != nil {
			t.Errorf("%s: NewScopes: %v", tc.profile, err)
			continue
		}
		for _, p := range []string{`\.secruna\policy.yaml`, `\bin\sx.exe`, `\{a}\{b\settings.json`, `\.claude\settings.json`, `\.codex\config.toml`} {
			if !scopes.InScope(lower(tc.profile+p), action.ScopeGuard) {
				t.Errorf("%s%s is not in scope guard", tc.profile, p)
			}
		}
		if scopes.InScope(lower(tc.neighbour+`\bin\sx.exe`), action.ScopeGuard) {
			t.Errorf("%s is in scope guard: %s was read as a pattern", tc.neighbour, tc.profile)
		}
		doc, err := selfprotect.Builtin(h)
		if err != nil {
			t.Fatalf("%s: %v", tc.profile, err)
		}
		for _, r := range doc.Rules {
			switch r.ID {
			case selfprotect.RuleFilesReadState:
				if !slices.ContainsFunc(r.When.PathGlob, func(text string) bool {
					g, err := action.CompileGlob(text, ctx)
					return err == nil && g.Match(lower(tc.profile+`\.secruna\control\device.key.json`))
				}) {
					t.Errorf("%s: no glob of %v holds the device key", tc.profile, r.When.PathGlob)
				}
			case selfprotect.RuleCommandsBinary:
				if !slices.Contains(r.When.Program, tc.program) {
					t.Errorf("%s: programs %q lack %q", tc.profile, r.When.Program, tc.program)
				}
			}
		}
	}
}
