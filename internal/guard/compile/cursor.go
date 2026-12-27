// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/secruna/secruna/pkg/policy"
)

const cursorClient = "cursor"

// CursorOptions supplies resolved device paths and Scan results to the pure
// Cursor compiler (policy-language B.2). ConfigDir is the resolved
// CURSOR_CONFIG_DIR and XDGConfigHome the resolved XDG_CONFIG_HOME, when set;
// a ConfigDir other than ~/.cursor, or one set together with XDGConfigHome,
// refuses the user scope.
// BuiltinScopes and Servers have the meaning of ClaudeOptions; Servers are the
// MCP servers configured in Cursor. No environment is read.
type CursorOptions struct {
	OS, Scope, UserHome, ProjectRoot, ConfigDir, XDGConfigHome, BinaryPath, StateHome string
	BuiltinScopes                                                                     map[string][]string
	Servers                                                                           []ClaudeMCPServer
}

// CursorFile is one destination file and the Guard-owned elements for it.
type CursorFile struct {
	Path, Strategy string
	Elements       []ClaudeElement
}

// CursorPlan is the Cursor target: the hooks file shared by the IDE and the CLI,
// and the Cursor CLI native settings file (nil when nothing native is written).
// The Cursor IDE has no native settings file (B.1, B.6 N14); a note says so.
type CursorPlan struct {
	Hooks CursorFile
	CLI   *CursorFile
	Notes []policy.CompileNote
}

type cursorEntry struct {
	Command    string `json:"command"`
	Timeout    int    `json:"timeout"`
	Matcher    string `json:"matcher,omitempty"`
	FailClosed bool   `json:"failClosed,omitempty"`
}

// Cursor compiles policy-language B.1–B.3 and B.6 (N2, N4, N5, N6, N8, N11,
// N23) for Cursor. c must be a validated effective policy. Unknown or unresolved
// input refuses the whole plan; native settings are written only in enforce.
func Cursor(c *policy.Compiled, o CursorOptions) (CursorPlan, error) {
	var p CursorPlan
	if c == nil || (c.PolicyMode != policy.ModeEnforce && c.PolicyMode != policy.ModeObserve) ||
		!absoluteClaude(o.OS, o.BinaryPath) || !absoluteClaude(o.OS, o.StateHome) {
		return p, fmt.Errorf("%w: unresolved Cursor registration input", ErrInput)
	}
	name := o.BinaryPath[strings.LastIndexAny(o.BinaryPath, `/\`)+1:]
	bin, okBin := cursorQuote(o.BinaryPath)
	home, okHome := cursorQuote(o.StateHome)
	if !okBin || !okHome || name != "secruna" && name != "secruna.exe" {
		// The ownership marker (B.4) must recognise every entry Guard writes.
		return p, fmt.Errorf("%w: Cursor command cannot carry the ownership marker", ErrInput)
	}
	hooks, cli, err := cursorPaths(o)
	if err != nil {
		return p, err
	}
	enforce := c.PolicyMode == policy.ModeEnforce
	p.Hooks = CursorFile{Path: hooks, Strategy: "merge_json"}
	p.Hooks.add([]string{"version"}, 1, false)
	// The registered events of B.3; the first four are the permission events
	// that carry failClosed in enforce.
	for i, event := range []string{"preToolUse", "beforeShellExecution", "beforeMCPExecution", "beforeReadFile", "postToolUse", "postToolUseFailure", "sessionStart"} {
		e := cursorEntry{Command: bin + " guard hook --client " + cursorClient + " --event " + event + " --home " + home, Timeout: 10}
		if o.OS == "windows" {
			e.Command = cursorWindowsCommand(o.BinaryPath, o.StateHome, event)
		}
		if i < 4 {
			e.Timeout, e.FailClosed = 120, enforce
		}
		if event == "preToolUse" || event == "postToolUse" || event == "postToolUseFailure" {
			e.Matcher = "*"
		}
		p.Hooks.add([]string{"hooks", event}, []cursorEntry{e}, true)
	}
	p.note("cursor-ide", "native", "the Cursor IDE has no native deny list in files (its permissions.json has no deny list, integrations/cursor.md §3.2); no IDE native setting is written and the hook alone enforces")
	if !enforce {
		if cli != "" {
			// The plan holds no CLI file, so applying it cannot take out entries written before.
			p.note("cursor-cli", "native", "observe writes no Cursor CLI native setting and leaves any denies of an earlier enforce install in "+cli+"; run secruna guard remove before the change to observe, or delete them by hand")
		}
		return p, nil
	}
	if cli == "" {
		p.note("cursor-cli", "native", "Cursor has no system-scope native settings file (team policy lives in the dashboard); no Cursor CLI native setting is written")
		return p, nil
	}
	deny, err := nativeCursor(&p, c, o)
	if err != nil {
		return CursorPlan{}, err
	}
	if o.OS == "windows" {
		p.note("cursor-cli", "native", "path patterns with a Windows drive are not verified on a real Cursor CLI; the hook decides the same paths")
	}
	p.CLI = &CursorFile{Path: cli, Strategy: "merge_json"}
	p.CLI.add([]string{"permissions", "deny"}, deny, true)
	return p, nil
}

// add only receives concrete JSON-serializable compiler values (no arbitrary input).
func (f *CursorFile) add(path []string, value any, appendArray bool) {
	b, _ := json.Marshal(value)
	f.Elements = append(f.Elements, ClaudeElement{Path: path, Value: b, Append: appendArray})
}

func (p *CursorPlan) note(client, id, text string) {
	p.Notes = append(p.Notes, policy.CompileNote{RuleID: id, Client: client, Note: text})
}

// cursorQuote returns a path for Cursor's single command string, which runs
// through a shell (B.1 principle 2): single-quoted when it holds a space or
// another character outside a plain path set. A quote or control character
// cannot be carried and refuses.
func cursorQuote(p string) (string, bool) {
	plain := true
	for _, r := range p {
		switch {
		case r == '\'' || r < 0x20 || r == 0x7f:
			return "", false
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(`/\._-:+@,=`, r):
		default:
			plain = false
		}
	}
	if plain {
		return p, true
	}
	return "'" + p + "'", true
}

// cursorPaths resolves the hooks and Cursor CLI files of B.2. cli is "" at
// system scope, where Cursor has no native settings file (B.2 scope rule 5).
func cursorPaths(o CursorOptions) (hooks, cli string, err error) {
	join := func(root, tail string) string {
		p := strings.TrimRight(root, `/\`) + "/" + tail
		if o.OS == "windows" {
			p = strings.ReplaceAll(p, "/", `\`)
		}
		return p
	}
	switch o.Scope {
	case "user":
		if !absoluteClaude(o.OS, o.UserHome) {
			break
		}
		root := join(o.UserHome, ".cursor")
		// Where the IDE reads hooks.json under a relocated CURSOR_CONFIG_DIR, and
		// whether it or XDG_CONFIG_HOME wins for the CLI file, is not documented:
		// refuse rather than write a hooks file no client may read.
		if o.ConfigDir != "" && (o.XDGConfigHome != "" || join(o.ConfigDir, "") != join(root, "")) {
			break
		}
		cli = join(root, "cli-config.json")
		if o.XDGConfigHome != "" {
			if !absoluteClaude(o.OS, o.XDGConfigHome) {
				break
			}
			cli = join(o.XDGConfigHome, "cursor/cli-config.json")
		}
		return join(root, "hooks.json"), cli, nil
	case "project":
		if !absoluteClaude(o.OS, o.ProjectRoot) {
			break
		}
		return join(o.ProjectRoot, ".cursor/hooks.json"), join(o.ProjectRoot, ".cursor/cli.json"), nil
	case "system":
		root, state := "", ""
		switch o.OS {
		case "darwin":
			root, state = "/Library/Application Support/Cursor", "/var/db/secruna"
		case "linux":
			root, state = "/etc/cursor", "/var/lib/secruna"
		case "windows":
			root, state = `C:\ProgramData\Cursor`, `C:\ProgramData\Secruna`
		}
		if root == "" || strings.ReplaceAll(o.StateHome, `\`, "/") != strings.ReplaceAll(state, `\`, "/") {
			break
		}
		return join(root, "hooks.json"), "", nil
	}
	return "", "", fmt.Errorf("%w: unresolved Cursor destination", ErrInput)
}
