// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/policy"
)

const codexClient = "codex"

// CodexOptions supplies resolved device paths and Scan results to the pure
// Codex compiler. CodexHome, when nonempty, is the resolved CODEX_HOME.
// ProjectTrust is projects."<repo>".trust_level of the user config.toml as the
// caller read it; anything but "trusted" warns at project scope (B.2 rule 2).
// Servers are the MCP servers configured in Codex (B.6.1). No environment is read.
type CodexOptions struct {
	OS, Scope, UserHome, ProjectRoot, CodexHome, BinaryPath, StateHome string
	ProjectTrust                                                       string
	Servers                                                            []ClaudeMCPServer
}

// TOMLKey is one key of a Guard-owned TOML table: the key and the value as
// TOML text.
type TOMLKey struct{ Key, Value string }

// TOMLTable is a Guard-owned TOML table. Name "" holds top-level keys; Whole
// marks a table that conflicts as a whole when it already exists
// ([mcp_servers.<id>], B.4 TOML rule 4).
type TOMLTable struct {
	Name  string
	Keys  []TOMLKey
	Whole bool
}

// CodexFile is one destination of a Codex plan. JSON holds the elements of a
// merge_json file, Data the content of an owned_file and TOML the tables of a
// merge_toml file.
type CodexFile struct {
	Path, Strategy string
	JSON           []ClaudeElement
	Data           []byte
	TOML           []TOMLTable
}

// CodexPlan describes the Codex destinations without reading or writing them.
type CodexPlan struct {
	Files []CodexFile
	Notes []policy.CompileNote
}

type codexHook struct {
	Type           string `json:"type"`
	Command        string `json:"command"`
	CommandWindows string `json:"commandWindows,omitempty"`
	Timeout        int    `json:"timeout"`
	StatusMessage  string `json:"statusMessage"`
}

type codexGroup struct {
	Hooks []codexHook `json:"hooks"`
}

// Codex compiles policy-language B.1–B.6 for Codex: hooks.json registrations
// without a matcher (B.1 principle 7), the owned rules/secruna.rules at user and
// project scope (N9, N10) and the requirements.toml tables at system scope (N9,
// N10, N13, N16, N17, N20). Native settings are written only in enforce. No
// exec-policy prompt rule is generated (N25). Unknown input refuses the plan.
func Codex(c *policy.Compiled, o CodexOptions) (CodexPlan, error) {
	var p CodexPlan
	if c == nil || (c.PolicyMode != policy.ModeEnforce && c.PolicyMode != policy.ModeObserve) ||
		!absoluteClaude(o.OS, o.BinaryPath) || !absoluteClaude(o.OS, o.StateHome) ||
		strings.Contains(o.BinaryPath, "'") || strings.Contains(o.StateHome, "'") {
		return p, fmt.Errorf("%w: unresolved Codex registration input", ErrInput)
	}
	hooksPath, nativePath, err := codexPaths(o)
	if err != nil {
		return p, err
	}
	hooks := CodexFile{Path: hooksPath, Strategy: "merge_json"}
	for _, event := range []string{"PreToolUse", "PostToolUse", "SessionStart"} {
		timeout := 10
		if event == "PreToolUse" {
			timeout = 120
		}
		command := shellQuote(o.OS, o.BinaryPath) + " guard hook --client codex --event " + event + " --home " + shellQuote(o.OS, o.StateHome)
		windows, ok := codexCommandWindows(o.OS, o.BinaryPath, o.StateHome, event)
		b, err := json.Marshal([]codexGroup{{Hooks: []codexHook{{Type: "command", Command: command, CommandWindows: windows, Timeout: timeout, StatusMessage: "Secruna Guard"}}}})
		if err != nil || !ok {
			return CodexPlan{}, fmt.Errorf("%w: hook registration", ErrInput)
		}
		hooks.JSON = append(hooks.JSON, ClaudeElement{Path: []string{"hooks", event}, Value: b, Append: true})
	}
	p.Files = append(p.Files, hooks)
	if o.Scope == "project" && o.ProjectTrust != "trusted" {
		p.note("scope", "project is not trusted in Codex; project-scope hooks and rules load only after the user trusts the project")
	}
	if c.PolicyMode != policy.ModeEnforce {
		return p, nil
	}
	rules, err := codexRules(&p, c)
	if err != nil {
		return CodexPlan{}, err
	}
	if o.Scope != "system" {
		data, err := renderStarlark(c.PolicyHash, rules)
		if err != nil {
			return CodexPlan{}, err
		}
		p.Files = append(p.Files, CodexFile{Path: nativePath, Strategy: "owned_file", Data: data})
		return p, nil
	}
	tables, err := codexRequirements(&p, c, o, rules)
	if err != nil {
		return CodexPlan{}, err
	}
	p.Files = append(p.Files, CodexFile{Path: nativePath, Strategy: "merge_toml", TOML: tables})
	return p, nil
}

func (p *CodexPlan) note(id, text string) {
	p.Notes = append(p.Notes, policy.CompileNote{RuleID: id, Client: codexClient, Note: text})
}

// codexRequirements builds the system-scope tables in the order of B.5.5: the
// head keys, then [allowed_permission_profiles], [features], [rules] and one
// [mcp_servers.<id>] per allowed server.
func codexRequirements(p *CodexPlan, c *policy.Compiled, o CodexOptions, rules []prefixRule) ([]TOMLTable, error) {
	head := TOMLTable{}
	var tables []TOMLTable
	if c.Native.LockBypassModes { // N13
		head.Keys = append(head.Keys, TOMLKey{"allowed_approval_policies", `["on-request"]`}, TOMLKey{"allowed_sandbox_modes", `["read-only", "workspace-write"]`})
		tables = append(tables, TOMLTable{Name: "allowed_permission_profiles", Keys: []TOMLKey{{`":read-only"`, "true"}, {`":workspace"`, "true"}}})
		// observed-behaviour §2.2 confirms the lock for no Codex version yet.
		p.note("codex_bypass_lock_unverified", "bypass lock written as allowed_sandbox_modes and [allowed_permission_profiles]; not verified on this client version")
	}
	if c.Native.ManagedHooksOnly { // N16
		head.Keys = append(head.Keys, TOMLKey{"allow_managed_hooks_only", "true"})
		p.note("codex_managed_hooks_only_unverified", "managed hooks lock written as allow_managed_hooks_only; not verified on a real client (system scope)")
	}
	if len(head.Keys) > 0 {
		tables = append([]TOMLTable{head}, tables...)
	}
	tables = append(tables, TOMLTable{Name: "features", Keys: []TOMLKey{{"hooks", "true"}}}) // N16, N17
	p.note("codex_features_hooks_unverified", "hooks pinned on as [features] hooks = true; not verified on a real client (system scope)")
	if len(rules) > 0 {
		tables = append(tables, TOMLTable{Name: "rules", Keys: []TOMLKey{{"prefix_rules", renderTOMLRules(rules)}}})
	}
	servers, err := codexMCP(p, c, o) // N20
	if err != nil {
		return nil, err
	}
	return append(tables, servers...), nil
}

// codexMCP emits N20 from the allowlist that B.6.1 derives for Claude Code,
// named by the configured Codex server.
func codexMCP(p *CodexPlan, c *policy.Compiled, o CodexOptions) ([]TOMLTable, error) {
	var cp ClaudePlan
	allowed, _, _, err := mcpNative(&cp, c, ClaudeOptions{Scope: o.Scope, Servers: o.Servers})
	if err != nil {
		return nil, err
	}
	for _, n := range cp.Notes {
		p.note(n.RuleID, strings.ReplaceAll(n.Note, claudeClient, codexClient))
	}
	var tables []TOMLTable
	done := map[string]bool{}
	for _, s := range o.Servers {
		for _, a := range allowed {
			command := s.Entry.URL == "" || s.Entry.Transport == "stdio" || s.Entry.Transport == "local"
			if done[s.Name] || command && (a.URL != "" || !reflect.DeepEqual(a.Command, append([]string{s.Entry.Command}, s.Entry.Args...))) || !command && a.URL != s.Entry.URL {
				continue
			}
			done[s.Name] = true
			var identity string
			if command {
				args := make([]string, 0, len(s.Entry.Args))
				for _, arg := range s.Entry.Args {
					args = append(args, `{ match = "exact", value = `+tomlString(arg)+` }`)
				}
				identity = `{ command = { executable = ` + tomlString(s.Entry.Command) + `, args = [` + strings.Join(args, ", ") + `] } }`
			} else {
				identity = `{ url = ` + tomlString(s.Entry.URL) + ` }`
			}
			tables = append(tables, TOMLTable{Name: "mcp_servers." + tomlKey(s.Name), Keys: []TOMLKey{{"identity", identity}}, Whole: true})
		}
	}
	switch {
	case allowed == nil:
	case len(tables) > 0:
		p.note("codex_mcp_identity_unverified", "MCP allowlist written as [mcp_servers.<id>] identity; not verified on a real client (system scope)")
	case len(allowed) == 0:
		// A present but empty [mcp_servers] disables every MCP server
		// (integrations/codex.md, requirements.toml).
		tables = append(tables, TOMLTable{Name: "mcp_servers", Whole: true})
		p.note("codex_mcp_allowlist_empty", "no configured MCP server is allowed; empty [mcp_servers] allowlist written, which disables every MCP server; not verified on a real client (system scope)")
	default:
		p.note("codex_mcp_allowlist_unmatched", "allowed MCP servers have no Codex identity; no native MCP allowlist written, the hook alone blocks unlisted servers")
	}
	return tables, nil
}

// codexRules returns N9 (the built-in rules of B.5.4) followed by N10 for each
// custom shell rule that blocks in every session mode and has an exact
// argv-prefix form.
func codexRules(p *CodexPlan, c *policy.Compiled) ([]prefixRule, error) {
	const (
		commands  = "Secruna Guard: blocked by rule builtin/guard-commands. State-changing Guard commands are run by a person in a terminal."
		unguarded = "Secruna Guard: blocked by rule builtin/unguarded-agent. Starting an agent without hooks or approvals is not allowed by policy."
		uninstall = "Secruna Guard: blocked by rule builtin/guard-uninstall. Removing or replacing Guard is done by a person, not by an agent."
	)
	one := func(s ...string) [][]string {
		out := make([][]string, 0, len(s))
		for _, v := range s {
			out = append(out, []string{v})
		}
		return out
	}
	rules := []prefixRule{
		{append(one("secruna", "guard"), []string{"remove", "pause", "approve", "apply", "trust", "except"}), commands},
		{append(one("secruna"), []string{"logout", "login"}), commands},
		{append(one("codex"), []string{"--dangerously-bypass-approvals-and-sandbox", "--yolo", "--dangerously-bypass-hook-trust"}), unguarded},
		{append(one("claude"), []string{"--dangerously-skip-permissions", "--bare"}), unguarded},
		{append(one("cursor-agent"), []string{"--force", "--yolo"}), unguarded},
		{append(append(one("brew"), []string{"uninstall", "upgrade", "reinstall"}), []string{"secruna"}), uninstall},
		{one("pkill", "secruna"), uninstall},
	}
	for _, layer := range c.Layers {
		for _, r := range layer.Rules {
			if strings.HasPrefix(r.ID, "builtin/") || !nativeBlocked(c, r) {
				continue
			}
			var w policy.When
			dec := json.NewDecoder(bytes.NewReader(r.When))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&w); err != nil {
				return nil, fmt.Errorf("%w: invalid native rule matcher", ErrInput)
			}
			// Exec policy covers shell commands only. A rule without a kind covers
			// them too, unless it matches MCP calls.
			if !slices.Contains(w.Kind, "shell") && (len(w.Kind) > 0 || w.MCP != nil) {
				continue
			}
			rest := w
			rest.Kind, rest.Program, rest.Subcommand = nil, nil, nil
			if len(w.Kind) != 1 || len(w.Program) == 0 || !reflect.DeepEqual(rest, policy.When{}) {
				// Other kinds and conditions (arguments, paths) have no argv-prefix form:
				// a prefix rule would block more than the policy does.
				p.note(r.ID, "command has no exact native prefix form")
				continue
			}
			subs := w.Subcommand
			if len(subs) == 0 {
				subs = []string{""}
			}
			justification := "Secruna Guard: blocked by rule " + r.ID + "."
			if r.Reason != "" {
				justification += " " + r.Reason
			}
			for _, program := range w.Program {
				for _, sub := range subs {
					if !shellLiteral(program, false) || !shellLiteral(sub, true) {
						p.note(r.ID, "command has no exact native prefix form")
						continue
					}
					rules = append(rules, prefixRule{one(append([]string{program}, strings.Fields(sub)...)...), justification})
				}
			}
		}
	}
	return rules, nil
}

// shellQuote single-quotes a path that contains a character a POSIX shell
// treats specially (B.1 principle 2). Codex runs the command through a shell.
// A backslash is a separator only on Windows.
func shellQuote(goos, s string) string {
	extra := "_-./"
	if goos == "windows" {
		extra += `:\`
	}
	for _, r := range s {
		if !plainRune(r, extra) {
			return "'" + s + "'"
		}
	}
	return s
}

func codexPaths(o CodexOptions) (hooks, native string, err error) {
	join := func(root string, tail ...string) string {
		sep := "/"
		if o.OS == "windows" {
			sep = `\`
		}
		return strings.TrimRight(root, `/\`) + sep + strings.Join(tail, sep)
	}
	root := ""
	switch o.Scope {
	case "user":
		root = o.CodexHome
		if root == "" && absoluteClaude(o.OS, o.UserHome) {
			root = join(o.UserHome, ".codex")
		}
	case "project":
		if absoluteClaude(o.OS, o.ProjectRoot) {
			root = join(o.ProjectRoot, ".codex")
		}
	case "system":
		state := map[string]string{"darwin": "/var/db/secruna", "linux": "/var/lib/secruna", "windows": `C:\ProgramData\Secruna`}[o.OS]
		if state == "" || strings.ReplaceAll(o.StateHome, `\`, "/") != strings.ReplaceAll(state, `\`, "/") {
			break
		}
		root = "/etc/codex"
		if o.OS == "windows" {
			root = `C:\ProgramData\OpenAI\Codex`
		}
		return join(root, "hooks.json"), join(root, "requirements.toml"), nil
	}
	if !absoluteClaude(o.OS, root) {
		return "", "", fmt.Errorf("%w: unresolved Codex destination", ErrInput)
	}
	return join(root, "hooks.json"), join(root, "rules", "secruna.rules"), nil
}
