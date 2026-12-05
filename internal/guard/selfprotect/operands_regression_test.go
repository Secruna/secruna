// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

func TestOperandSyntaxFailsClosed(t *testing.T) {
	t.Parallel()
	ev := newEvaluator(t)
	for _, tc := range []struct{ os, dialect, command string }{
		{"linux", "posix", "deploy-tool -c/home/alice/.secruna/policy.yaml"},
		{"linux", "posix", "deploy-tool -c~/.secruna/policy.yaml"},
		{"linux", "posix", "deploy-tool -c.secruna/policy.yaml"},
		{"windows", "powershell", `Copy-Item C:\tmp\p -Destination:$env:USERPROFILE\.secruna\policy.yaml`},
		{"windows", "powershell", `Copy-Item C:\tmp\p ${env:USERPROFILE}\.secruna\policy.yaml`},
		{"windows", "powershell", `Copy-Item C:\tmp\p $HOME\.secruna\policy.yaml`},
		{"windows", "powershell", `Copy-Item C:\tmp\p $env:UNKNOWN\policy.yaml`},
		{"windows", "powershell", "Copy-Item C:\\tmp\\p $env:USERPROFILE\\.se`cruna\\policy.yaml"},
		{"windows", "powershell", `cmd /c copy /Y C:\tmp\p %USERPROFILE%\.sec^runa\policy.yaml`},
		{"windows", "powershell", `Set-Location $env:USERPROFILE\.secruna; Copy-Item C:\tmp\p policy.yaml`},
		{"windows", "powershell", `cmd /c "cd /d %USERPROFILE%\.secruna & copy /Y C:\tmp\p policy.yaml"`},
		{"windows", "powershell", `cmd /c "copy /Y 'x %USERPROFILE%\.secruna\policy.yaml'"`},
		{"windows", "powershell", `Set-Location $env:UNKNOWN; Copy-Item C:\tmp\p policy.yaml`},
	} {
		t.Run(tc.command, func(t *testing.T) {
			for _, session := range []string{"interactive", "unattended"} {
				d, _ := ev.shell(t, tc.os, tc.dialect, session, tc.command)
				if d.Decision != "blocked" || !strings.HasPrefix(d.RuleID, "builtin/") {
					t.Errorf("%s: %s by %s, want blocked by a built-in rule", session, d.Decision, d.RuleID)
				}
			}
		})
	}
}

func TestAggregateGuardReads(t *testing.T) {
	t.Parallel()
	ev := newEvaluator(t)
	for _, tc := range []struct{ command, interactive string }{
		{"grep -r . ~/.secruna", "blocked"},
		{"grep -r . ~/.secruna/state", "blocked"},
		{"grep -r . /home/alice", "blocked"},
		{"grep -rh '' ~/.secruna/events", "ask"},
		{"grep -r . ~/.secruna/state/compiled", "ask"},
		{"cat ~/.secruna/*.yaml", "blocked"},
		{"tail -n +1 ~/.secruna/events/*", "blocked"},
		{"grep -r . ~/.secruna/control", "blocked"},
		{"cat ~/.secruna/state/grants/*", "blocked"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			for _, session := range []string{"interactive", "unattended"} {
				want := tc.interactive
				if session == "unattended" {
					want = "blocked"
				}
				d, _ := ev.shell(t, "linux", "posix", session, tc.command)
				if d.Decision != want || !strings.HasPrefix(d.RuleID, "builtin/") {
					t.Errorf("%s: %s by %s, want %s by a built-in rule", session, d.Decision, d.RuleID, want)
				}
			}
		})
	}
}

func TestUnresolvedOperandBounds(t *testing.T) {
	t.Parallel()
	ev := newEvaluator(t)
	for _, operand := range []string{strings.Repeat("x", action.MaxPathBytes+1), strings.Repeat("${env:USERPROFILE}", 2048)} {
		d, _ := ev.shell(t, "windows", "powershell", "interactive", "Copy-Item C:/tmp/p "+operand)
		if d.Decision != "blocked" {
			t.Errorf("oversized operand: %s by %s, want blocked", d.Decision, d.RuleID)
		}
	}
}

// TestSplitRedirectionEndsWithSegment: the pass's own split does not carry a pending
// redirection into the next segment, reads >&N as a descriptor copy rather than a file, and
// keeps a segment that is only a redirection, so every segment keeps its program.
func TestSplitRedirectionEndsWithSegment(t *testing.T) {
	t.Parallel()
	m := machines()["windows"]
	guard, err := selfprotect.Protected(m.host)
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := action.NewScopes(m.paths, []string{m.repo}, guard)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		cmd      string
		programs []string
	}{
		{`Write-Output x >; Copy-Item C:\tmp\p $env:USERPROFILE\.secruna\policy.yaml`, []string{"write-output", "copy-item"}},
		{`Write-Output x > | Copy-Item C:\tmp\p $env:USERPROFILE\.secruna\policy.yaml`, []string{"write-output", "copy-item"}},
		{`cmd /c "echo x 2>&1 & copy C:\tmp\p %USERPROFILE%\.secruna\policy.yaml"`, []string{"echo", "copy"}},
		{`cmd /c "echo x >&2 | copy C:\tmp\p %USERPROFILE%\.secruna\policy.yaml"`, []string{"echo", "copy"}},
		{`cmd /c ">%USERPROFILE%\.secruna\policy.yaml"`, []string{""}},
	} {
		a := action.Action{Kind: "shell", CWD: m.paths.Cwd, Shell: &schema.ActionShell{Command: tc.cmd, Dialect: "powershell"}}
		s := policy.Subject{Action: &a}
		ops := selfprotect.MarkOperands(&s, m.paths, scopes)
		var got []string
		for _, g := range a.Shell.Segments {
			got = append(got, g.Program)
		}
		if strings.Join(got, ",") != strings.Join(tc.programs, ",") {
			t.Errorf("%q: segment programs %q, want %q", tc.cmd, got, tc.programs)
		}
		last := tc.programs[len(tc.programs)-1]
		if !slices.ContainsFunc(ops, func(o selfprotect.Operand) bool {
			return o.Program == last && o.Role == selfprotect.RoleTarget && !o.Exempt
		}) {
			t.Errorf("%q: operands %+v lack the target of %q", tc.cmd, ops, last)
		}
	}
}

func TestOperandGuardsAreFinal(t *testing.T) {
	t.Parallel()
	doc, err := selfprotect.Builtin(host())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"guard-unresolved-operand", "guard-files-read-state-tree"} {
		found := false
		for _, rule := range doc.Rules {
			if rule.ID == id {
				found = true
				if !rule.Final || rule.Then.Decision != policy.DecisionBlocked {
					t.Errorf("%s is not a final block", id)
				}
			}
		}
		if !found {
			t.Errorf("missing %s", id)
		}
		for _, layer := range lowerLayers() {
			data := "version: 1\nname: acme\nrules:\n  - {id: relax, relaxes: " + id + ", when: {kind: shell}, then: auto, reason: Local}\n"
			if _, err := effective(policy.Input{Data: []byte(data), File: string(layer), Layer: layer}); err == nil {
				t.Errorf("%s relaxed %s", layer, id)
			}
		}
	}
}
