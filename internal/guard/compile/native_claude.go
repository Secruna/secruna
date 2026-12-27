// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/pkg/policy"
)

// relaxableNote marks a rule that has a native form but does not block in every case.
const relaxableNote = "block may be relaxed or overridden; native deny omitted"

func nativeClaude(p *ClaudePlan, c *policy.Compiled, o ClaudeOptions) error {
	deny := []string{}
	addPaths := func(globs []string, read, write bool) error {
		for _, glob := range globs {
			g, ok := claudeGlob(glob, o.Scope)
			if !ok {
				return fmt.Errorf("%w: unrepresentable built-in scope", ErrInput)
			}
			if read {
				deny = append(deny, "Read("+g+")")
			}
			if write {
				deny = append(deny, "Edit("+g+")")
			}
		}
		return nil
	}
	for _, s := range []struct {
		name        string
		read, write bool
	}{{"secrets", true, true}, {"guard-state", true, false}, {"guard", false, true}} {
		if len(o.BuiltinScopes[s.name]) == 0 {
			return fmt.Errorf("%w: absent built-in scope", ErrInput)
		}
		if err := addPaths(o.BuiltinScopes[s.name], s.read, s.write); err != nil {
			return err
		}
	}
	for _, sub := range []string{"guard remove", "guard pause", "guard approve", "guard apply", "guard trust", "guard except", "logout", "login"} {
		deny = append(deny, bashDeny("secruna "+sub)...)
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
				return fmt.Errorf("%w: invalid native rule matcher", ErrInput)
			}
			rest := w
			rest.Kind = nil
			rest.PathIn = nil
			if len(w.PathIn) > 0 && reflect.DeepEqual(rest, policy.When{}) && len(w.Kind) > 0 && allKinds(w.Kind, "file_read", "file_write") {
				if !always {
					p.note(r.ID, relaxableNote)
					continue
				}
				for _, scope := range w.PathIn {
					globs := c.Scopes[scope]
					if scope == "secrets" || scope == "guard" {
						globs = o.BuiltinScopes[scope]
					}
					if len(globs) == 0 {
						p.note(r.ID, "scope has no native path form")
					}
					for _, g := range globs {
						native, ok := claudeGlob(g, o.Scope)
						if !ok {
							p.note(r.ID, "scope has no native path form at this install scope")
							continue
						}
						if slices.Contains(w.Kind, "file_read") {
							deny = append(deny, "Read("+native+")")
						}
						if slices.Contains(w.Kind, "file_write") {
							deny = append(deny, "Edit("+native+")")
						}
					}
				}
				continue
			}
			rest = w
			rest.Kind = nil
			rest.Program = nil
			rest.Subcommand = nil
			if len(w.Kind) == 1 && w.Kind[0] == "shell" && len(w.Program) > 0 && reflect.DeepEqual(rest, policy.When{}) {
				if !always {
					p.note(r.ID, relaxableNote)
					continue
				}
				subs := w.Subcommand
				if len(subs) == 0 {
					subs = []string{""}
				}
				for _, program := range w.Program {
					for _, sub := range subs {
						if !shellLiteral(program, false) || !shellLiteral(sub, true) {
							p.note(r.ID, "command has no exact native prefix form")
							continue
						}
						prefix := program
						if sub != "" {
							prefix += " " + sub
						}
						deny = append(deny, bashDeny(prefix)...)
					}
				}
			}
		}
	}
	allowed, blocked, tools, err := mcpNative(p, c, o)
	if err != nil {
		return err
	}
	deny = append(deny, tools...)
	unique := []string{}
	seen := map[string]bool{}
	for _, d := range deny {
		if !seen[d] {
			unique = append(unique, d)
			seen[d] = true
		}
	}
	p.add([]string{"permissions", "deny"}, unique, true)
	if o.OS == "windows" && slices.ContainsFunc(unique, func(d string) bool { return strings.Contains(d, "(///") }) {
		p.note("claude_unc_paths_unverified", "network paths are written as ///server/share patterns; not verified on a real client, the hook decides the same paths")
	}
	if c.Native.LockBypassModes && o.Scope != "project" {
		p.add([]string{"permissions", "disableBypassPermissionsMode"}, "disable", false)
	}
	if o.Scope == "system" {
		version, err := claudeFloor(o.MinimumVersion)
		if err != nil {
			return err
		}
		p.add([]string{"requiredMinimumVersion"}, version, false) // N18
		p.note("claude_minimum_version_unverified", "version floor written as requiredMinimumVersion in the managed drop-in; not verified on a real client (system scope)")
		if c.Native.ManagedHooksOnly { // N15
			p.add([]string{"allowManagedHooksOnly"}, true, false)
			p.note("claude_managed_hooks_only_unverified", "managed hooks lock written as allowManagedHooksOnly in the managed drop-in; not verified on a real client (system scope)")
			if allowed != nil {
				p.add([]string{"allowManagedMcpServersOnly"}, true, false)
			}
		}
	}
	if allowed != nil {
		p.add([]string{"allowedMcpServers"}, allowed, false)
	}
	if len(blocked) > 0 {
		p.add([]string{"deniedMcpServers"}, blocked, true)
	}
	return nil
}

func nativeBlocked(c *policy.Compiled, r policy.CompiledRule) bool {
	if r.Mode != policy.ModeEnforce || r.Then.Decision != policy.DecisionBlocked || r.Unattended || len(r.RelaxableBy) > 0 {
		return false
	}
	// A final rule in a higher layer can shadow this deny, including only in
	// unattended sessions. Without a proof of disjoint matchers, keep it hook-only.
	// Mode follows EffMode (A.5.3): only observe takes no part, an unset mode enforces,
	// and a built-in rule has the policy mode. A rule that is not final, built-in or
	// not, combines by strictness and cannot lower a block (A.5.3 steps 2 and 4).
	for _, layer := range c.Layers {
		if slices.ContainsFunc(layer.Rules, func(other policy.CompiledRule) bool { return other.ID == r.ID }) {
			break
		}
		for _, other := range layer.Rules {
			if other.Final && (other.Mode != policy.ModeObserve || layer.Layer == policy.LayerBuiltin) &&
				other.Then.Decision != policy.DecisionBlocked && !disjointKinds(r, other) {
				return false
			}
		}
	}
	for _, x := range c.Exceptions {
		if x.Relaxes == r.ID {
			return false
		}
	}
	for _, l := range c.Layers {
		for _, other := range l.Rules {
			if other.Relaxes == r.ID {
				return false
			}
		}
	}
	return true
}

// disjointKinds reports whether no action can match both the blocking rule r and other: an
// action has one kind, and both rules name theirs. The client may apply a path deny to the
// files of a shell command as well, so a path rule is not disjoint from a shell rule.
func disjointKinds(r, other policy.CompiledRule) bool {
	var a, b policy.When
	if json.Unmarshal(r.When, &a) != nil || json.Unmarshal(other.When, &b) != nil || len(a.Kind) == 0 || len(b.Kind) == 0 {
		return false
	}
	if slices.Contains(b.Kind, "shell") && (slices.Contains(a.Kind, "file_read") || slices.Contains(a.Kind, "file_write")) {
		return false
	}
	return !slices.ContainsFunc(a.Kind, func(k string) bool { return slices.Contains(b.Kind, k) })
}

func allKinds(kinds []string, first, second string) bool {
	for _, k := range kinds {
		if k != first && k != second {
			return false
		}
	}
	return true
}

func bashDeny(prefix string) []string {
	return []string{"Bash(" + prefix + ")", "Bash(" + prefix + " *)"}
}

func shellLiteral(s string, spaces bool) bool {
	if s == "" {
		return spaces
	}
	if strings.TrimSpace(s) != s || strings.Contains(s, "  ") {
		return false
	}
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_-./", r) || spaces && r == ' ' {
			continue
		}
		return false
	}
	return true
}

func claudeGlob(g, scope string) (string, bool) {
	g = strings.ReplaceAll(g, `\`, "/")
	g = strings.ReplaceAll(g, "${home}/", "~/")
	g = strings.ReplaceAll(g, "%USERPROFILE%/", "~/")
	if strings.HasPrefix(g, "${workspace}/") {
		if scope != "project" {
			return "", false
		}
		g = "/" + strings.TrimPrefix(g, "${workspace}/")
		return g, !strings.ContainsAny(g, "$%()\x00\r\n")
	}
	if g == "" || strings.ContainsAny(g, "$%()\x00\r\n") {
		return "", false
	}
	switch {
	case strings.HasPrefix(g, "~/"):
		return g, true
	case strings.HasPrefix(g, "/**/"):
		return "/" + g, true
	case strings.HasPrefix(g, "**/"):
		return "//" + g, true
	case strings.HasPrefix(g, "/"):
		return "/" + g, true
	case len(g) > 3 && g[1] == ':' && g[2] == '/' && (g[0] >= 'a' && g[0] <= 'z' || g[0] >= 'A' && g[0] <= 'Z'):
		// Claude Code normalises C:\x to /c/x on Windows ([B-5]).
		return "//" + strings.ToLower(g[:1]) + g[2:], true
	default:
		return "", false
	}
}

func claudeFloor(existing string) (string, error) {
	const floor = "2.1.295"
	if existing == "" {
		return floor, nil
	}
	parts := strings.Split(existing, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("%w: invalid managed version", ErrInput)
	}
	nums := []int{}
	for _, s := range parts {
		// Canonical decimal only: no sign, no leading zero. A value the client may not
		// read must not stand in for the floor.
		v, err := strconv.Atoi(s)
		if err != nil || v < 0 || strconv.Itoa(v) != s {
			return "", fmt.Errorf("%w: invalid managed version", ErrInput)
		}
		nums = append(nums, v)
	}
	if slices.Compare(nums, []int{2, 1, 295}) > 0 {
		return fmt.Sprintf("%d.%d.%d", nums[0], nums[1], nums[2]), nil
	}
	return floor, nil
}
