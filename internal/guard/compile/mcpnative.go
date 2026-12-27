// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/policy"
)

// ClaudeMCPServer holds a configured launch, never environment or header values.
// Context belongs to the configuration source, not the install destination.
type ClaudeMCPServer struct {
	Name    string
	Entry   mcpid.Entry
	Context mcpid.Context
}
type claudeNativeServer struct {
	Command []string `json:"serverCommand,omitempty"`
	URL     string   `json:"serverUrl,omitempty"`
}

func mcpNative(p *ClaudePlan, c *policy.Compiled, o ClaudeOptions) (allowed, denied []claudeNativeServer, tools []string, err error) {
	if len(c.Defaults) == 0 || len(c.UnattendedDefaults) == 0 || len(c.MCP) == 0 {
		return nil, nil, nil, fmt.Errorf("%w: absent MCP policy", ErrInput)
	}
	if c.Defaults[len(c.Defaults)-1]["mcp.unlisted"] == policy.DecisionBlocked && c.UnattendedDefaults[len(c.UnattendedDefaults)-1]["mcp.unlisted"] == policy.DecisionBlocked && o.Scope != "project" {
		allowed = []claudeNativeServer{}
	}
	// Native MCP settings cannot represent rule precedence or conditional permits. A
	// blocked registry entry is an implicit final rule (A.4.4): only another final rule can
	// shadow it, and then every decision stays in the hook. Any other permit can still lift
	// mcp.unlisted, which is a default, so it only rules out the allowlist.
	for _, layer := range c.Layers {
		for _, r := range layer.Rules {
			if r.Final && mcpMayPermit(r) {
				p.note(r.ID, "MCP rules may permit calls; native MCP settings omitted")
				return nil, nil, nil, nil
			}
		}
	}
	for _, layer := range c.Layers {
		for _, r := range layer.Rules {
			if allowed != nil && mcpMayPermit(r) {
				p.note(r.ID, "MCP rules may permit calls; native MCP allowlist omitted")
				allowed = nil
			}
		}
	}
	for _, x := range c.Exceptions {
		if allowed != nil && mcpMayPermit(x.CompiledRule) {
			p.note(x.ID, "MCP exceptions may permit calls; native MCP allowlist omitted")
			allowed = nil
		}
	}
	// The last entry of MCP and of both default lists is the fold over every layer
	// (policy.Compiled), not one layer. The registry has no unattended values.
	registry := c.MCP[len(c.MCP)-1]
	if o.Servers == nil && allowed != nil && slices.ContainsFunc(slices.Collect(maps.Values(registry)), mayPermitServer) {
		// Without discovery the allowlist would leave out servers the registry permits.
		allowed = nil
		for _, name := range slices.Sorted(maps.Keys(registry)) {
			if mayPermitServer(registry[name]) {
				p.note("registry."+name, "configured MCP servers were not discovered; native MCP allowlist omitted")
			}
		}
	}
	matched, configured := map[string]bool{}, map[string]bool{}
	if len(o.Servers) > 4096 {
		return nil, nil, nil, fmt.Errorf("%w: MCP server limit", ErrInput)
	}
	for _, s := range o.Servers {
		id, e := mcpid.LaunchID(s.Entry, s.Context)
		if e != nil {
			return nil, nil, nil, fmt.Errorf("%w: invalid configured MCP launch", ErrInput)
		}
		configured[s.Name] = true
		// B.6.1 permits name-only hook decisions, but never name-only native
		// entries. An allowlist would deny these permitted calls by omission.
		// Keep this restriction in the hook (B.1 principle 4), including the
		// managed-only lock, which nativeClaude emits only with an allowlist.
		if reg := registry[s.Name]; allowed != nil && reg.Identity == "" && mayPermitServer(reg) {
			allowed = nil
			p.note("registry."+s.Name, "name-only registry decisions may permit calls; native MCP allowlist omitted")
		}
		entry := claudeNativeServer{URL: s.Entry.URL}
		if s.Entry.URL == "" || s.Entry.Transport == "stdio" || s.Entry.Transport == "local" {
			entry.URL = ""
			entry.Command = append([]string{s.Entry.Command}, s.Entry.Args...)
		}
		for _, name := range slices.Sorted(maps.Keys(registry)) {
			reg := registry[name]
			if reg.Identity == "" || id.ID != reg.Identity {
				continue
			}
			matched[name] = true
			fullBlock := reg.Values["default"].Then.Decision == policy.DecisionBlocked
			for key, v := range reg.Values {
				if strings.HasPrefix(key, "tools.") && v.Then.Decision != policy.DecisionBlocked {
					fullBlock = false
				}
			}
			switch {
			case fullBlock:
				denied = appendNative(denied, entry)
			case allowed != nil && strings.Contains(entry.URL, "*"):
				// serverUrl is a pattern: as an allow entry it would admit more than the
				// pinned launch. Omitting only this entry would block a permitted server.
				allowed = nil
				p.note("registry."+name, "configured URL is a pattern; native MCP allowlist omitted")
			case allowed != nil:
				allowed = appendNative(allowed, entry)
			}
			for _, key := range slices.Sorted(maps.Keys(reg.Values)) {
				glob, ok := strings.CutPrefix(key, "tools.")
				if !ok || reg.Values[key].Then.Decision != policy.DecisionBlocked {
					continue
				}
				// Exact tools beat globs in the policy registry, so a weaker exact entry that
				// the wildcard matches prevents translating it safely. Among matching globs
				// the strictest wins, so a weaker glob does not.
				if !mcpToolLiteral(s.Name, false) || !mcpToolLiteral(glob, true) || weakerExactTool(reg, glob) {
					p.note("registry."+name, "tool has no unconditional native deny form")
					continue
				}
				tools = append(tools, "mcp__"+s.Name+"__"+glob)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(registry)) {
		switch {
		case registry[name].Identity == "": // B.6.1 step 3: names are not identities
			p.note("registry."+name, "server "+name+" has no identity; native entry not written")
		case o.Servers == nil:
			p.note("registry."+name, "configured MCP servers were not discovered; native entry not written")
		case !matched[name] && configured[name]: // configured under the name, but another launch
			p.note("registry."+name, "server "+name+" is configured in "+claudeClient+" with a different launch_id; native entry not written")
		case !matched[name]: // B.6.1 step 5
			p.note("registry."+name, "server "+name+" is not configured in "+claudeClient+"; native allowlist entry not written")
		}
	}
	return allowed, denied, tools, nil
}

// mayPermitServer reports whether any decision of a registry entry is weaker than blocked.
func mayPermitServer(reg policy.CompiledServer) bool {
	for _, v := range reg.Values {
		if v.Then.Decision != policy.DecisionBlocked {
			return true
		}
	}
	return false
}

// weakerExactTool reports whether the wildcard glob matches a tool that reg names exactly
// with a decision weaker than blocked. glob has passed mcpToolLiteral; letter case is
// ignored, because the comparison of the client is not known.
func weakerExactTool(reg policy.CompiledServer, glob string) bool {
	if !strings.Contains(glob, "*") {
		return false
	}
	re, err := regexp.Compile(`(?is)^` + strings.ReplaceAll(regexp.QuoteMeta(glob), `\*`, `.*`) + `$`)
	for key, v := range reg.Values {
		tool, ok := strings.CutPrefix(key, "tools.")
		if ok && v.Then.Decision != policy.DecisionBlocked && !strings.ContainsAny(tool, `*?[]{}\`) && (err != nil || re.MatchString(tool)) {
			return true
		}
	}
	return false
}

func appendNative(dst []claudeNativeServer, e claudeNativeServer) []claudeNativeServer {
	for _, v := range dst {
		if v.URL == e.URL && slices.Equal(v.Command, e.Command) {
			return dst
		}
	}
	return append(dst, e)
}

func mcpToolLiteral(s string, wildcard bool) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_.-", r) || wildcard && r == '*' {
			continue
		}
		return false
	}
	return true
}

// AbsoluteRoot reports whether p is an absolute root for goos without
// expansion characters. Package mcpdiscover validates its roots with it.
func AbsoluteRoot(goos, p string) bool { return absoluteClaude(goos, p) }

// mcpMayPermit reports whether r can give an MCP call a decision weaker than blocked. Only
// observe takes no part; an unset mode enforces (EffMode, A.5.3).
func mcpMayPermit(r policy.CompiledRule) bool {
	if r.Mode == policy.ModeObserve || r.Then.Decision == policy.DecisionBlocked {
		return false
	}
	var w policy.When
	if json.Unmarshal(r.When, &w) != nil {
		return true
	}
	return len(w.Kind) == 0 || slices.Contains(w.Kind, "mcp_call")
}
