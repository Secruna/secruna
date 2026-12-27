// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/secruna/secruna/pkg/policy"
)

const claudeClient = "claude-code"

// ClaudeOptions supplies resolved device paths and Scan results to the pure compiler.
// BuiltinScopes contains the device's secrets, guard and guard-state globs, before
// native path conversion. The caller computes guard from the installed protected set.
// Servers is the discovery result: nil means that no discovery ran, which omits a native
// MCP allowlist that could leave out a permitted server; an empty list means none configured.
// ConfigDir, when nonempty, is the resolved CLAUDE_CONFIG_DIR. No environment is read.
type ClaudeOptions struct {
	OS, Scope, UserHome, ProjectRoot, ConfigDir, BinaryPath, StateHome string
	BuiltinScopes                                                      map[string][]string
	Servers                                                            []ClaudeMCPServer
	// MinimumVersion is the already resolved managed version floor, if present.
	MinimumVersion string
}

// ClaudeElement is an owned JSON path and value. Append marks array additions;
// scalar conflicts and merging existing client bytes belong to the apply transaction.
type ClaudeElement struct {
	Path   []string
	Value  json.RawMessage
	Append bool
}

// ClaudePlan describes one destination without reading or writing client settings.
type ClaudePlan struct {
	Path, Strategy string
	Elements       []ClaudeElement
	Notes          []policy.CompileNote
}

type claudeHook struct {
	Type          string   `json:"type"`
	Command       string   `json:"command"`
	Args          []string `json:"args"`
	Timeout       int      `json:"timeout"`
	StatusMessage string   `json:"statusMessage"`
	OnFailure     string   `json:"onFailure,omitempty"`
}
type claudeGroup struct {
	Matcher string       `json:"matcher,omitempty"`
	Hooks   []claudeHook `json:"hooks"`
}

// ClaudeCode compiles policy-language B.1–B.3 and B.6 to owned elements.
// c must be a validated effective policy from the compiled-policy cache. Unknown
// install inputs refuse the whole plan. Native scope globs are required in enforce.
func ClaudeCode(c *policy.Compiled, o ClaudeOptions) (ClaudePlan, error) {
	var p ClaudePlan
	if c == nil || (c.PolicyMode != policy.ModeEnforce && c.PolicyMode != policy.ModeObserve) ||
		!absoluteClaude(o.OS, o.BinaryPath) || !absoluteClaude(o.OS, o.StateHome) || !windowsExe(o.OS, o.BinaryPath) {
		return p, fmt.Errorf("%w: unresolved Claude registration input", ErrInput)
	}
	destination, strategy, err := claudePath(o)
	if err != nil {
		return p, err
	}
	p.Path, p.Strategy = destination, strategy
	p.Elements = claudeHookElements(o.BinaryPath, o.StateHome, c.PolicyMode == policy.ModeEnforce)
	if c.PolicyMode == policy.ModeEnforce {
		if err := nativeClaude(&p, c, o); err != nil {
			return ClaudePlan{}, err
		}
	}
	return p, nil
}

// ClaudePluginHooks returns the §11.5 plugin registrations using PATH lookup.
// Plugins cannot configure fail-closed behavior or pin a device-specific home.
func ClaudePluginHooks() map[string]json.RawMessage {
	hooks := make(map[string]json.RawMessage)
	for _, e := range claudeHookElements("secruna", "", false) {
		hooks[e.Path[1]] = e.Value
	}
	return hooks
}

func claudeHookElements(binary, home string, failClosed bool) []ClaudeElement {
	var p ClaudePlan
	for _, event := range []string{"PreToolUse", "PostToolUse", "PostToolUseFailure", "SessionStart", "ConfigChange"} {
		h := claudeHook{Type: "command", Command: binary, Args: []string{"guard", "hook", "--client", claudeClient, "--event", event}, Timeout: 10, StatusMessage: "Secruna Guard"}
		if home != "" {
			h.Args = append(h.Args, "--home", home)
		}
		matcher := ""
		if event == "PreToolUse" || event == "PostToolUse" || event == "PostToolUseFailure" {
			matcher = "*"
		}
		if event == "PreToolUse" {
			h.Timeout = 120
			if failClosed {
				h.OnFailure = "block"
			}
		}
		p.add([]string{"hooks", event}, []claudeGroup{{Matcher: matcher, Hooks: []claudeHook{h}}}, true)
	}
	return p.Elements
}

// add only receives concrete JSON-serializable compiler values (no arbitrary input).
func (p *ClaudePlan) add(path []string, value any, appendArray bool) {
	b, _ := json.Marshal(value)
	p.Elements = append(p.Elements, ClaudeElement{Path: path, Value: b, Append: appendArray})
}

func (p *ClaudePlan) note(id, text string) {
	p.Notes = append(p.Notes, policy.CompileNote{RuleID: id, Client: claudeClient, Note: text})
}

func absoluteClaude(goos, p string) bool {
	if p == "" || strings.ContainsAny(p, "~$%\x00\r\n") {
		return false
	}
	switch goos {
	case "darwin", "linux":
		return strings.HasPrefix(p, "/")
	case "windows":
		return len(p) > 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && (p[2] == '/' || p[2] == '\\') || networkPath(p)
	default:
		return false
	}
}

// networkPath reports whether p starts with a UNC root, \\server\share.
func networkPath(p string) bool {
	rest, ok := strings.CutPrefix(p, `\\`)
	parts := strings.SplitN(rest, `\`, 3)
	return ok && len(parts) > 1 && parts[0] != "" && parts[1] != ""
}

func claudePath(o ClaudeOptions) (string, string, error) {
	join := func(root, tail string) string {
		p := strings.TrimRight(root, `/\`) + "/" + tail
		if o.OS == "windows" {
			p = strings.ReplaceAll(p, "/", `\`)
		}
		return p
	}
	switch o.Scope {
	case "user":
		root := o.ConfigDir
		if root == "" {
			if !absoluteClaude(o.OS, o.UserHome) {
				break
			}
			root = join(o.UserHome, ".claude")
		}
		if !absoluteClaude(o.OS, root) {
			break
		}
		return join(root, "settings.json"), "merge_json", nil
	case "project":
		if !absoluteClaude(o.OS, o.ProjectRoot) {
			break
		}
		return join(o.ProjectRoot, ".claude/settings.local.json"), "merge_json", nil
	case "system":
		root, state := "", ""
		switch o.OS {
		case "darwin":
			root, state = "/Library/Application Support/ClaudeCode", "/var/db/secruna"
		case "linux":
			root, state = "/etc/claude-code", "/var/lib/secruna"
		case "windows":
			root, state = `C:\Program Files\ClaudeCode`, `C:\ProgramData\Secruna`
		}
		if root == "" || strings.ReplaceAll(o.StateHome, `\`, "/") != strings.ReplaceAll(state, `\`, "/") {
			break
		}
		return join(root, "managed-settings.d/50-secruna.json"), "owned_file", nil
	}
	return "", "", fmt.Errorf("%w: unresolved Claude destination", ErrInput)
}
