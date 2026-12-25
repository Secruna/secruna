// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/secruna/secruna/internal/scan/versions"
	"github.com/secruna/secruna/pkg/policy"
)

// Target keys of the compile report and the capability matrix (policy-language B.12).
const (
	TargetClaudeCode = "claude-code"
	TargetCursorIDE  = "cursor-ide"
	TargetCursorCLI  = "cursor-cli"
	TargetCodex      = "codex"
)

// ErrClientRefused wraps every refusal of CheckApply (B.9): the client is below
// its minimum, below its fail-closed floor in enforce, or unknown.
var ErrClientRefused = errors.New("client version refused")

// Capability is one column of the capability matrix of B.8 for a client and
// version: the capability values as the table prints them and the gap codes.
type Capability struct {
	Target, Column                                         string
	PreExecutionDeny, NativeAsk, FailClosed, MCPServerName string
	PostOutcome, SessionStart, PermissionMode, NativeDeny  string
	ManagedHooksOnly, UserHookTrust                        string
	Gaps                                                   []string
}

// Minimum is one row of B.9. Install is the minimum to install; Enforce the
// minimum for enforce without --allow-fail-open. "" means none fixed (or, for
// Enforce of Codex, not applicable: enforce is allowed with the gap reported).
type Minimum struct {
	Target, Install, Enforce, Basis string
}

const belowMinimum = "below_minimum_version"

// Minimums returns the B.9 table in target order: the one data source of
// apply, explain, status and the documentation generator.
func Minimums() []Minimum {
	return []Minimum{
		{TargetClaudeCode, "2.1.274", "2.1.295", "hook input carries mcp_server (install); onFailure (enforce); integrations/claude-code.md §7"},
		{TargetCursorIDE, "3.0.0", "3.0.0", "workspace-defined Claude hooks fix and current event set; integrations/cursor.md §8 (UNVERIFIED floor)"},
		{TargetCursorCLI, "", "", "none fixed; doctor must pass a round trip before status reports ok; integrations/cursor.md §2.5"},
		{TargetCodex, "0.166.0", "", "integrations/codex.md §6 (UNVERIFIED hook availability); no fail-closed switch"},
	}
}

func minimumOf(target string) (Minimum, bool) {
	for _, m := range Minimums() {
		if m.Target == target {
			return m, true
		}
	}
	return Minimum{}, false
}

// TargetName is the display name of a target key, "" for an unknown target.
func TargetName(target string) string {
	return map[string]string{TargetClaudeCode: "Claude Code", TargetCursorIDE: "Cursor IDE", TargetCursorCLI: "Cursor CLI", TargetCodex: "Codex"}[target]
}

// column returns the B.8 column of a target; for Claude Code the version picks it.
func column(target, version string) (Capability, bool) {
	cursor := []string{"ask_not_enforced_on_preToolUse", "ask_not_available_on_beforeReadFile", "no_session_mode_field"}
	switch {
	case target == TargetClaudeCode && atLeast(version, "2.1.295"):
		return Capability{TargetClaudeCode, "Claude Code ≥ 2.1.295", "yes", "yes", "yes (onFailure)", "yes", "yes", "yes", "yes", "yes", "yes", "no", []string{}}, true
	case target == TargetClaudeCode && atLeast(version, "2.1.274"):
		return Capability{TargetClaudeCode, "Claude Code 2.1.274–2.1.294", "yes", "yes", "no", "yes (mcp_server)", "yes", "yes", "yes", "yes", "yes", "no", []string{"fail_open_on_hook_failure"}}, true
	case target == TargetClaudeCode:
		return Capability{TargetClaudeCode, "Claude Code < 2.1.274", "yes", "yes", "no", "no (from tool name)", "yes", "yes", "yes", "yes", "yes", "no", []string{belowMinimum}}, true
	case target == TargetCursorIDE:
		return Capability{TargetCursorIDE, "Cursor IDE ≥ 3.0.0", "yes", "shell, MCP", "yes (failClosed)", "yes", "yes", "yes", "no", "no", "no", "no", cursor}, true
	case target == TargetCursorCLI:
		return Capability{TargetCursorCLI, "Cursor CLI", "per build (doctor)", "shell, MCP", "yes (failClosed)", "yes", "per build", "per build", "no", "yes", "no", "no", append(cursor, "cli_hooks_unverified")}, true
	case target == TargetCodex:
		return Capability{TargetCodex, "Codex ≥ 0.166.0", "yes", "no", "no", "from tool name", "yes (tool_response shape)", "yes", "yes", "exec-policy rules", "yes", "yes", []string{"no_native_ask", "hook_failure_does_not_block", "hosted_tools_not_covered", "trust_pending"}}, true
	}
	return Capability{}, false
}

// Capabilities returns the B.8 column for target at version. A version that is
// absent or does not parse counts as below the minimum (fail closed).
func Capabilities(target, version string) (Capability, error) {
	c, ok := column(target, version)
	if !ok {
		return Capability{}, fmt.Errorf("%w: unknown client target", ErrInput)
	}
	if m, _ := minimumOf(target); target != TargetClaudeCode && m.Install != "" && !atLeast(version, m.Install) {
		c.Gaps = append([]string{belowMinimum}, c.Gaps...)
	}
	return c, nil
}

// CheckApply is the B.9 refusal of guard apply for one client: below the
// minimum to install it refuses in every mode, with the upgrade instruction;
// in enforce below the fail-closed floor it refuses unless allowFailOpen.
// An unknown target, mode or version refuses (fail closed).
func CheckApply(target, version string, mode policy.Mode, allowFailOpen bool) error {
	m, ok := minimumOf(target)
	if !ok {
		return fmt.Errorf("%w: unknown client target", ErrClientRefused)
	}
	if mode != policy.ModeEnforce && mode != policy.ModeObserve {
		return fmt.Errorf("%w: unknown policy mode", ErrClientRefused)
	}
	name, shown := TargetName(target), "(version unknown)"
	if _, ok := parseVersion(version); ok {
		shown = version
	}
	if m.Install != "" && !atLeast(version, m.Install) {
		return fmt.Errorf("%w: %s %s is below the minimum supported version %s; upgrade %s to %s or later and re-run secruna guard apply",
			ErrClientRefused, name, shown, m.Install, name, m.Install)
	}
	if mode == policy.ModeEnforce && m.Enforce != "" && !allowFailOpen && !atLeast(version, m.Enforce) {
		return fmt.Errorf("%w: %s %s cannot fail closed (enforce needs %s or later); upgrade it, or re-run with --allow-fail-open to accept that a failed hook lets the call run",
			ErrClientRefused, name, shown, m.Enforce)
	}
	return nil
}

// ParseClientVersion reads the version from the --version output of the
// client of target ("2.1.327 (Claude Code)", "codex-cli 0.171.0", the bare
// version for Cursor). Other output leaves the version unknown (an error).
func ParseClientVersion(target string, out []byte) (string, error) {
	program, ok := map[string]string{TargetClaudeCode: "claude", TargetCursorIDE: "cursor", TargetCursorCLI: "cursor-agent", TargetCodex: "codex"}[target]
	if !ok {
		return "", fmt.Errorf("%w: unknown client target", ErrInput)
	}
	v, ok := versions.Parse(program, out)
	if !ok {
		return "", fmt.Errorf("%w: unrecognised --version output", ErrInput)
	}
	return v, nil
}

// parseVersion returns the numeric dotted part of v (a pre-release or build
// suffix after '-' or '+' is ignored). ok is false for anything else.
func parseVersion(v string) ([]int, bool) {
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return nil, false
	}
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

// atLeast reports whether version parses and is not below floor.
func atLeast(version, floor string) bool {
	a, okA := parseVersion(version)
	b, okB := parseVersion(floor)
	if !okA || !okB {
		return false
	}
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return x > y
		}
	}
	return true
}
