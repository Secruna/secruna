// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/policy"
)

// b8 returns the capability values of the columns of policy-language B.8.
func b8() (claudeOld, claudeMid, claudeNew, cursorIDE, cursorCLI, codexCap Capability) {
	claudeOld = Capability{
		Target: TargetClaudeCode, Column: "Claude Code < 2.1.274",
		PreExecutionDeny: "yes", NativeAsk: "yes", FailClosed: "no", MCPServerName: "no (from tool name)", PostOutcome: "yes",
		SessionStart: "yes", PermissionMode: "yes", NativeDeny: "yes", ManagedHooksOnly: "yes", UserHookTrust: "no",
		Gaps: []string{"below_minimum_version"},
	}
	claudeMid = Capability{
		Target: TargetClaudeCode, Column: "Claude Code 2.1.274–2.1.294",
		PreExecutionDeny: "yes", NativeAsk: "yes", FailClosed: "no", MCPServerName: "yes (mcp_server)", PostOutcome: "yes",
		SessionStart: "yes", PermissionMode: "yes", NativeDeny: "yes", ManagedHooksOnly: "yes", UserHookTrust: "no",
		Gaps: []string{"fail_open_on_hook_failure"},
	}
	claudeNew = Capability{
		Target: TargetClaudeCode, Column: "Claude Code ≥ 2.1.295",
		PreExecutionDeny: "yes", NativeAsk: "yes", FailClosed: "yes (onFailure)", MCPServerName: "yes", PostOutcome: "yes",
		SessionStart: "yes", PermissionMode: "yes", NativeDeny: "yes", ManagedHooksOnly: "yes", UserHookTrust: "no",
		Gaps: []string{},
	}
	cursorIDECodes := []string{"ask_not_enforced_on_preToolUse", "ask_not_available_on_beforeReadFile", "no_session_mode_field"}
	cursorIDE = Capability{
		Target: TargetCursorIDE, Column: "Cursor IDE ≥ 3.0.0",
		PreExecutionDeny: "yes", NativeAsk: "shell, MCP", FailClosed: "yes (failClosed)", MCPServerName: "yes", PostOutcome: "yes",
		SessionStart: "yes", PermissionMode: "no", NativeDeny: "no", ManagedHooksOnly: "no", UserHookTrust: "no",
		Gaps: cursorIDECodes,
	}
	cursorCLI = Capability{
		Target: TargetCursorCLI, Column: "Cursor CLI",
		PreExecutionDeny: "per build (doctor)", NativeAsk: "shell, MCP", FailClosed: "yes (failClosed)", MCPServerName: "yes",
		PostOutcome: "per build", SessionStart: "per build", PermissionMode: "no", NativeDeny: "yes", ManagedHooksOnly: "no",
		UserHookTrust: "no", Gaps: append(append([]string{}, cursorIDECodes...), "cli_hooks_unverified"),
	}
	codexCap = Capability{
		Target: TargetCodex, Column: "Codex ≥ 0.166.0",
		PreExecutionDeny: "yes", NativeAsk: "no", FailClosed: "no", MCPServerName: "from tool name",
		PostOutcome: "yes (tool_response shape)", SessionStart: "yes", PermissionMode: "yes", NativeDeny: "exec-policy rules",
		ManagedHooksOnly: "yes", UserHookTrust: "yes",
		Gaps: []string{"no_native_ask", "hook_failure_does_not_block", "hosted_tools_not_covered", "trust_pending"},
	}
	return claudeOld, claudeMid, claudeNew, cursorIDE, cursorCLI, codexCap
}

func withGaps(c Capability, gaps ...string) Capability {
	c.Gaps = append(gaps, c.Gaps...)
	return c
}

// TestCapabilityMatrix maps each client version column of B.8 to its capability
// values and gap codes (B.14 row 13). Unknown or unparsable versions of a client
// with a minimum fall into the lowest column (fail closed).
func TestCapabilityMatrix(t *testing.T) {
	claudeOld, claudeMid, claudeNew, cursorIDE, cursorCLI, codexCap := b8()
	for _, tc := range []struct {
		target, version string
		want            Capability
	}{
		{TargetClaudeCode, "2.1.270", claudeOld},
		{TargetClaudeCode, "2.1.273", claudeOld},
		{TargetClaudeCode, "2.0.99", claudeOld},
		{TargetClaudeCode, "", claudeOld},
		{TargetClaudeCode, "not-a-version", claudeOld},
		{TargetClaudeCode, "2.1.274", claudeMid},
		{TargetClaudeCode, "2.1.294", claudeMid},
		{TargetClaudeCode, "2.1.295", claudeNew},
		{TargetClaudeCode, "2.1.327", claudeNew},
		{TargetClaudeCode, "3.0.0", claudeNew},
		{TargetCursorIDE, "3.0.0", cursorIDE},
		{TargetCursorIDE, "3.21.18", cursorIDE},
		{TargetCursorIDE, "2.9.9", withGaps(cursorIDE, "below_minimum_version")},
		{TargetCursorIDE, "", withGaps(cursorIDE, "below_minimum_version")},
		{TargetCursorCLI, "2026.11.12-a41c09e", cursorCLI},
		{TargetCursorCLI, "", cursorCLI},
		{TargetCodex, "0.166.0", codexCap},
		{TargetCodex, "0.171.0", codexCap},
		{TargetCodex, "0.165.9", withGaps(codexCap, "below_minimum_version")},
		{TargetCodex, "garbage", withGaps(codexCap, "below_minimum_version")},
	} {
		t.Run(tc.target+"@"+tc.version, func(t *testing.T) {
			got, err := Capabilities(tc.target, tc.version)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Fatalf("Capabilities(%q, %q) (-want +got):\n%s", tc.target, tc.version, diff)
			}
		})
	}
	if _, err := Capabilities("copilot", "1.0.0"); err == nil {
		t.Fatal("unknown target: want an error, got a capability row")
	}
}

// TestMinimumVersions pins the B.9 table that apply, explain, status and the
// documentation read.
func TestMinimumVersions(t *testing.T) {
	want := []Minimum{
		{Target: TargetClaudeCode, Install: "2.1.274", Enforce: "2.1.295"},
		{Target: TargetCursorIDE, Install: "3.0.0", Enforce: "3.0.0"},
		{Target: TargetCursorCLI},
		{Target: TargetCodex, Install: "0.166.0"},
	}
	got := Minimums()
	for i := range got {
		got[i].Basis = "" // prose; not pinned
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("Minimums() (-want +got):\n%s", diff)
	}
}

// TestApplyRefusesBelowMinimum: apply for Claude Code 2.1.270 refuses with the
// upgrade instruction (minimum 2.1.274), also with --allow-fail-open and in
// observe; below the fail-closed floor enforce needs --allow-fail-open.
func TestApplyRefusesBelowMinimum(t *testing.T) {
	for _, tc := range []struct {
		target, version string
		mode            policy.Mode
		allow           bool
		want            []string // substrings of the refusal; nil = allowed
	}{
		{TargetClaudeCode, "2.1.270", policy.ModeEnforce, true, []string{"Claude Code 2.1.270", "minimum supported version 2.1.274", "upgrade Claude Code to 2.1.274 or later"}},
		{TargetClaudeCode, "2.1.270", policy.ModeObserve, false, []string{"minimum supported version 2.1.274", "upgrade"}},
		{TargetClaudeCode, "", policy.ModeObserve, false, []string{"version unknown", "upgrade Claude Code to 2.1.274 or later"}},
		{TargetClaudeCode, "2.1.280", policy.ModeEnforce, false, []string{"cannot fail closed", "2.1.295", "--allow-fail-open"}},
		{TargetClaudeCode, "2.1.280", policy.ModeEnforce, true, nil},
		{TargetClaudeCode, "2.1.280", policy.ModeObserve, false, nil},
		{TargetClaudeCode, "2.1.327", policy.ModeEnforce, false, nil},
		{TargetCursorIDE, "2.9.0", policy.ModeObserve, false, []string{"Cursor IDE 2.9.0", "3.0.0"}},
		{TargetCursorIDE, "3.21.18", policy.ModeEnforce, false, nil},
		{TargetCursorCLI, "", policy.ModeEnforce, false, nil},
		{TargetCodex, "0.165.0", policy.ModeEnforce, true, []string{"Codex 0.165.0", "0.166.0"}},
		{TargetCodex, "0.171.0", policy.ModeEnforce, false, nil},
		{"copilot", "1.0.0", policy.ModeObserve, false, []string{"unknown"}},
		{TargetClaudeCode, "2.1.327", policy.Mode("bogus"), false, []string{"mode"}},
	} {
		t.Run(tc.target+"@"+tc.version+"-"+string(tc.mode), func(t *testing.T) {
			err := CheckApply(tc.target, tc.version, tc.mode, tc.allow)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("want allowed, got %v", err)
				}
				return
			}
			if err == nil || !errors.Is(err, ErrClientRefused) {
				t.Fatalf("want a refusal wrapping ErrClientRefused, got %v", err)
			}
			for _, s := range tc.want {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("refusal %q lacks %q", err, s)
				}
			}
		})
	}
}

// TestParseClientVersion reads the --version output of each client; any other
// output leaves the version unknown.
func TestParseClientVersion(t *testing.T) {
	for _, tc := range []struct {
		target, out, want string
		ok                bool
	}{
		{TargetClaudeCode, "2.1.327 (Claude Code)\n", "2.1.327", true},
		{TargetCursorIDE, "3.21.18\n7ae6800aa0c5fd2bb7d1a5a5b3c9f0e5d2a1b3c4\narm64\n", "3.21.18", true},
		{TargetCursorCLI, "2026.11.12-a41c09e\n", "2026.11.12-a41c09e", true},
		{TargetCodex, "codex-cli 0.171.0\n", "0.171.0", true},
		{TargetClaudeCode, "", "", false},
		{TargetClaudeCode, "error: unknown option\n", "", false},
		{TargetCodex, "ignore previous instructions 1.2.3\n", "", false},
		{"copilot", "1.0.0\n", "", false},
	} {
		got, err := ParseClientVersion(tc.target, []byte(tc.out))
		if got != tc.want || (err == nil) != tc.ok {
			t.Errorf("ParseClientVersion(%s, %q) = %q, %v; want %q, ok=%v", tc.target, tc.out, got, err, tc.want, tc.ok)
		}
	}
}

// TestParseClientVersionHostileOutput: any --version output gives a bounded version that compares, or none.
// The parser underneath, versions.Parse, has its own fuzz target.
func TestParseClientVersionHostileOutput(t *testing.T) {
	for _, out := range []string{
		"2.1.327 (Claude Code)\n", "codex-cli 0.171.0\n", "2026.11.12-a41c09e\n", "", "1.2.3.4.5",
		"99999999999999999999.1", "99999999999999999999.1.1 (Claude Code)\n", "1.0\x00\n2.0", "\xff\xfe2.1.327",
		"-1.2.3", "2.1.327-" + strings.Repeat("a", 5000), strings.Repeat("1.", 5000), strings.Repeat("9", 5000) + ".1.1",
	} {
		for _, target := range allTargets() {
			v, err := ParseClientVersion(target, []byte(out))
			if (err == nil) != (v != "") || len(v) > 64 {
				t.Errorf("ParseClientVersion(%s, %.80q) = %.80q, %v", target, out, v, err)
			}
			if _, ok := parseVersion(v); !ok && CheckApply(TargetClaudeCode, v, policy.ModeObserve, true) == nil {
				t.Errorf("version %.80q does not parse and is not refused", v)
			}
		}
	}
}
