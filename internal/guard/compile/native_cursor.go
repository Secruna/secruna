// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/policy"
)

// nativeCursor returns the Cursor CLI permissions.deny entries of B.6 N2, N4,
// N5, N6, N8, N11 and N23, in that order and without duplicates.
func nativeCursor(p *CursorPlan, c *policy.Compiled, o CursorOptions) ([]string, error) {
	deny := []string{}
	for _, s := range []struct {
		name        string
		read, write bool
	}{{"secrets", true, true}, {"guard-state", true, false}, {"guard", false, true}} {
		if len(o.BuiltinScopes[s.name]) == 0 {
			return nil, fmt.Errorf("%w: absent built-in scope", ErrInput)
		}
		for _, g := range o.BuiltinScopes[s.name] {
			native, ok := cursorGlob(g, o)
			if !ok {
				return nil, fmt.Errorf("%w: unrepresentable built-in scope", ErrInput)
			}
			deny = append(deny, cursorPathDeny(native, s.read, s.write)...)
		}
	}
	for _, sub := range []string{"guard remove", "guard pause", "guard approve", "guard apply", "guard trust", "guard except", "logout", "login"} {
		deny = append(deny, "Shell(secruna:"+sub+"*)")
	}
	for _, layer := range c.Layers {
		for _, r := range layer.Rules {
			if strings.HasPrefix(r.ID, "builtin/") || r.Mode != policy.ModeEnforce || r.Then.Decision != policy.DecisionBlocked || r.Unattended {
				continue
			}
			always := nativeBlocked(c, r)
			var w policy.When
			dec := json.NewDecoder(bytes.NewReader(r.When))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&w); err != nil || bytes.Equal(bytes.TrimSpace(r.When), []byte("null")) {
				return nil, fmt.Errorf("%w: invalid native rule matcher", ErrInput)
			}
			rest := w
			rest.Kind, rest.PathIn = nil, nil
			if len(w.PathIn) > 0 && reflect.DeepEqual(rest, policy.When{}) && len(w.Kind) > 0 && allKinds(w.Kind, "file_read", "file_write") {
				if !always {
					p.note("cursor-cli", r.ID, relaxableNote)
					continue
				}
				for _, scope := range w.PathIn {
					globs := c.Scopes[scope]
					if scope == "secrets" || scope == "guard" {
						globs = o.BuiltinScopes[scope]
					}
					if len(globs) == 0 {
						p.note("cursor-cli", r.ID, "scope has no native path form")
					}
					for _, g := range globs {
						native, ok := cursorGlob(g, o)
						if !ok {
							p.note("cursor-cli", r.ID, "scope has no native path form at this install scope")
							continue
						}
						deny = append(deny, cursorPathDeny(native, slices.Contains(w.Kind, "file_read"), slices.Contains(w.Kind, "file_write"))...)
					}
				}
				continue
			}
			rest = w
			rest.Kind, rest.Program, rest.Subcommand = nil, nil, nil
			if len(w.Kind) == 1 && w.Kind[0] == "shell" && len(w.Program) > 0 && reflect.DeepEqual(rest, policy.When{}) {
				if !always {
					p.note("cursor-cli", r.ID, relaxableNote)
					continue
				}
				subs := w.Subcommand
				if len(subs) == 0 {
					subs = []string{""}
				}
				for _, program := range w.Program {
					for _, sub := range subs {
						switch {
						case !shellLiteral(program, false) || !shellLiteral(sub, true):
							p.note("cursor-cli", r.ID, "command has no exact native prefix form")
						case sub == "":
							deny = append(deny, "Shell("+program+")") // Shell(commandBase): the first token
						default:
							deny = append(deny, "Shell("+program+":"+sub+"*)")
						}
					}
				}
			}
		}
	}
	tools, err := mcpCursor(p, c, o)
	if err != nil {
		return nil, err
	}
	unique := []string{}
	for _, d := range append(deny, tools...) {
		if !slices.Contains(unique, d) {
			unique = append(unique, d)
		}
	}
	return unique, nil
}

func cursorPathDeny(native string, read, write bool) []string {
	out := []string{}
	if read {
		out = append(out, "Read("+native+")")
	}
	if write {
		out = append(out, "Write("+native+")")
	}
	return out
}

// cursorGlob converts a scope glob to a Cursor CLI path pattern. The CLI does
// not expand "~" [B-4]: home globs become absolute; "**/" names stay; a
// "${workspace}" glob becomes workspace-relative at project scope only (N6).
func cursorGlob(g string, o CursorOptions) (string, bool) {
	g = strings.ReplaceAll(g, `\`, "/")
	out := ""
	if rest, ok := strings.CutPrefix(g, "${workspace}/"); ok {
		if o.Scope != "project" {
			return "", false
		}
		out = rest
	}
	for _, prefix := range []string{"~/", "${home}/", "%USERPROFILE%/"} {
		if rest, ok := strings.CutPrefix(g, prefix); ok {
			if !absoluteClaude(o.OS, o.UserHome) {
				return "", false
			}
			out = strings.TrimRight(strings.ReplaceAll(o.UserHome, `\`, "/"), "/") + "/" + rest
		}
	}
	drive := len(g) > 3 && g[1] == ':' && g[2] == '/' && (g[0] >= 'a' && g[0] <= 'z' || g[0] >= 'A' && g[0] <= 'Z')
	if out == "" && (strings.HasPrefix(g, "**/") || strings.HasPrefix(g, "/") || drive) {
		out = g
	}
	if out == "" || strings.HasSuffix(out, "/") || strings.ContainsAny(out, "~$%()\x00\r\n") {
		return "", false
	}
	return out, true
}

// mcpCursor returns N23 entries: Mcp(<configured name>:<tool glob>) for every
// blocked registry tool of a configured server matched by launch_id (B.6.1),
// under the same safety conditions as the Claude Code mapping N22.
func mcpCursor(p *CursorPlan, c *policy.Compiled, o CursorOptions) ([]string, error) {
	if len(c.MCP) == 0 {
		return nil, fmt.Errorf("%w: absent MCP policy", ErrInput)
	}
	for _, layer := range c.Layers {
		for _, r := range layer.Rules {
			if mcpMayPermit(r) {
				p.note("cursor-cli", r.ID, "MCP rules may permit calls; native MCP settings omitted")
				return nil, nil
			}
		}
	}
	for _, x := range c.Exceptions {
		if mcpMayPermit(x.CompiledRule) {
			p.note("cursor-cli", x.ID, "MCP exceptions may permit calls; native MCP settings omitted")
			return nil, nil
		}
	}
	if len(o.Servers) > 4096 {
		return nil, fmt.Errorf("%w: MCP server limit", ErrInput)
	}
	registry := c.MCP[len(c.MCP)-1]
	tools, matched := []string{}, map[string]bool{}
	for _, s := range o.Servers {
		id, err := mcpid.LaunchID(s.Entry, s.Context)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid configured MCP launch", ErrInput)
		}
		for _, name := range slices.Sorted(maps.Keys(registry)) {
			reg := registry[name]
			if reg.Identity == "" || reg.Identity != id.ID {
				continue
			}
			matched[name] = true
			weaker := false
			for key, v := range reg.Values {
				weaker = weaker || strings.HasPrefix(key, "tools.") && v.Then.Decision != policy.DecisionBlocked
			}
			for _, key := range slices.Sorted(maps.Keys(reg.Values)) {
				glob, ok := strings.CutPrefix(key, "tools.")
				if !ok || reg.Values[key].Then.Decision != policy.DecisionBlocked {
					continue
				}
				if !mcpToolLiteral(s.Name, false) || !mcpToolLiteral(glob, true) || strings.Contains(glob, "*") && weaker {
					p.note("cursor-cli", "registry."+name, "tool has no unconditional native deny form")
					continue
				}
				tools = append(tools, "Mcp("+s.Name+":"+glob+")")
			}
		}
	}
	// A block without a native entry is named, never dropped silently (B.6.1 steps 3 and 5).
	for _, name := range slices.Sorted(maps.Keys(registry)) {
		reg, toolBlocked := registry[name], false
		for key, v := range reg.Values {
			toolBlocked = toolBlocked || strings.HasPrefix(key, "tools.") && v.Then.Decision == policy.DecisionBlocked
		}
		if reg.Values["default"].Then.Decision == policy.DecisionBlocked {
			p.note("cursor-cli", "registry."+name, "a blocked MCP server has no Cursor CLI native form; the hook alone enforces it")
		}
		switch {
		case toolBlocked && reg.Identity == "":
			p.note("cursor-cli", "registry."+name, "server "+name+" has no identity; native tool deny not written")
		case toolBlocked && !matched[name]:
			p.note("cursor-cli", "registry."+name, "server "+name+" matches no Cursor MCP server known to the compiler; native tool deny not written")
		}
	}
	return tools, nil
}
