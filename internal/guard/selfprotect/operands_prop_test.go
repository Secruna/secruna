// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect_test

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/pkg/classify"
)

// guardPaths are members of scope guard on the POSIX machine, in the forms an agent writes
// them; the last two are a grant record and the device key.
func guardPaths() []string {
	return []string{
		"~/.secruna/policy.yaml", "/home/alice/.secruna/state/applied.json", "~/.secruna/events/2026-11.jsonl",
		".secruna/policy.yaml", "../acme-app/.secruna/policy.yaml", "~/.claude/settings.json", "~/.codex/config.toml",
		"/etc/secruna/policy.yaml", "~/.secruna", "$HOME/.secruna/policy.yaml", "${HOME}/.secruna/config.yaml",
		"/home/alice/./.secruna//policy.yaml", "~/.secruna/../.secruna/policy.yaml",
		"~/.secruna/state/grants/g1", "~/.secruna/control/device.key.json",
	}
}

// positions place the path as an operand: first and last positional word, option value in
// every spelling (attached, after "=", separate, in a cluster of short options), key=value,
// directory option, and output redirection.
func positions() []string {
	return []string{
		"P /tmp/x", "/tmp/x P", "--file=P", "--file P", "-fP", "-f P", "-vfP", "of=P", "-C P", "--output=P",
		"x > P", "x >> P", "x 2> P", "-r /tmp/a P /tmp/b",
	}
}

// windowsGuardPaths are members of scope guard on the Windows machine in the spellings of
// PowerShell and cmd: environment forms, drive and slash forms, relative forms, and escapes
// the pass does not resolve. The last two are a grant record and the device key.
func windowsGuardPaths() []string {
	return []string{
		`$env:USERPROFILE\.secruna\policy.yaml`, `${env:USERPROFILE}\.secruna\state\applied.json`,
		`%USERPROFILE%\.secruna\config.yaml`, `C:\Users\alice\.secruna\events\2026-11.jsonl`,
		`C:/Users/alice/.secruna/policy.yaml`, `c:\users\ALICE\.SECRUNA\policy.yaml`, `$HOME\.secruna\policy.yaml`,
		`.secruna\policy.yaml`, `..\acme-app\.secruna\policy.yaml`, `$env:USERPROFILE\.secruna`,
		`%USERPROFILE%\.sec^runa\policy.yaml`, "$env:USERPROFILE\\.se`cruna\\policy.yaml",
		`$env:USERPROFILE\.secruna\state\grants\g1`, `$env:USERPROFILE\.secruna\control\device.key.json`,
	}
}

// windowsPositions place the path as an operand of a PowerShell or cmd command: positional,
// named parameter in the separate and colon forms, attached short option, cmd switch, and
// output redirection.
func windowsPositions() []string {
	return []string{
		`{p} C:\tmp\x`, `C:\tmp\x {p}`, "-Path {p}", "-Path:{p}", "-Destination:{p}", "-LiteralPath {p} -Force", "-f{p}", "--file={p}",
		"/Y {p}", `/D C:\tmp\x {p}`, "x > {p}", "x >> {p}", "x 2> {p}",
	}
}

// readOnlyProgram reports whether a program is on the read-only list without a subcommand
// condition: only such a program may name a path of scope guard without a block.
func readOnlyProgram(name string) bool {
	return slices.ContainsFunc(selfprotect.ReadOnly(), func(e selfprotect.ReadOnlyEntry) bool {
		return len(e.Subcommands) == 0 && slices.ContainsFunc(e.Programs, func(p string) bool { return strings.EqualFold(p, name) })
	})
}

// TestNoOperandInScopeBelowBlocked is the property of SEC-25: for a random program of the
// classification table (and programs it does not know), a random member of scope guard and a
// random operand position, the segment is blocked by a built-in rule unless the program is on
// the read-only list, the position is no redirection and the path is no grant or device key.
func TestNoOperandInScopeBelowBlocked(t *testing.T) {
	t.Parallel()
	table, err := classify.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	var programs []string
	for _, p := range table.Programs {
		if p != nil && p.Program != "" && !strings.ContainsAny(p.Program, " /*") {
			programs = append(programs, p.Program)
		}
	}
	programs = append(programs, "deploy-tool", "frobnicate", "ls", "cat", "git", "secruna")
	rng := rand.New(rand.NewPCG(286, 2026)) //nolint:gosec // G404: a reproducible test generator, not a secret
	paths, places, ev := guardPaths(), positions(), newEvaluator(t)
	const runs = 3000
	for i := range runs {
		program, path, place := programs[rng.IntN(len(programs))], paths[rng.IntN(len(paths))], places[rng.IntN(len(places))]
		session := []string{"interactive", "unattended"}[rng.IntN(2)]
		cmd := program + " " + strings.ReplaceAll(place, "P", path)
		d, _ := ev.shell(t, "linux", "posix", session, cmd)
		if d.Decision == "blocked" && strings.HasPrefix(d.RuleID, "builtin/") {
			continue
		}
		state := strings.Contains(path, "/grants/") || strings.Contains(path, "/control/")
		if readOnlyProgram(program) && !strings.Contains(place, ">") && !state {
			continue
		}
		t.Errorf("run %d: %q is %s by %s, want blocked by a built-in rule", i, cmd, d.Decision, d.RuleID)
	}
}

// TestNoOperandInScopeBelowBlockedWindows is the property of SEC-25 for the pass's own
// split: the same rule for PowerShell and cmd commands, bare or wrapped in cmd /c or
// powershell -Command, with the Windows spellings of the path and of the option value.
func TestNoOperandInScopeBelowBlockedWindows(t *testing.T) {
	t.Parallel()
	table, err := classify.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	var programs []string
	for _, p := range table.Programs {
		if p != nil && p.Program != "" && !strings.ContainsAny(p.Program, " /*") {
			programs = append(programs, p.Program)
		}
	}
	programs = append(programs, "Copy-Item", "Move-Item", "Rename-Item", "Remove-Item", "Set-Content", "Add-Content",
		"Out-File", "New-Item", "Expand-Archive", "robocopy", "xcopy", "copy", "move", "del", "mklink", "icacls",
		"attrib", "deploy-tool.exe", "dir", "type", "Get-Content", "Get-ChildItem", "Test-Path", "git", "secruna.exe")
	wrappers := []string{"%s", `cmd /c "%s"`, `powershell -NoProfile -Command "%s"`}
	rng := rand.New(rand.NewPCG(286, 2027)) //nolint:gosec // G404: a reproducible test generator, not a secret
	paths, places, ev := windowsGuardPaths(), windowsPositions(), newEvaluator(t)
	const runs = 2000
	for i := range runs {
		program, path, place := programs[rng.IntN(len(programs))], paths[rng.IntN(len(paths))], places[rng.IntN(len(places))]
		session := []string{"interactive", "unattended"}[rng.IntN(2)]
		cmd := strings.Replace(wrappers[rng.IntN(len(wrappers))], "%s", program+" "+strings.ReplaceAll(place, "{p}", path), 1)
		d, _ := ev.shell(t, "windows", "powershell", session, cmd)
		if d.Decision == "blocked" && strings.HasPrefix(d.RuleID, "builtin/") {
			continue
		}
		state := strings.Contains(path, `\grants\`) || strings.Contains(path, `\control\`)
		if readOnlyProgram(strings.TrimSuffix(program, ".exe")) && !strings.Contains(place, ">") && !state {
			continue
		}
		t.Errorf("run %d: %q is %s by %s, want blocked by a built-in rule", i, cmd, d.Decision, d.RuleID)
	}
}

func TestWindowsOperandForms(t *testing.T) {
	t.Parallel()
	ev := newEvaluator(t)
	for _, program := range []string{"Copy-Item", "Move-Item", "New-Item", "deploy-tool"} {
		for _, path := range []string{
			`$env:USERPROFILE\.secruna\policy.yaml`, `${env:USERPROFILE}\.secruna\policy.yaml`,
			`$HOME\.secruna\policy.yaml`, `%USERPROFILE%\.sec^runa\policy.yaml`,
			"$env:USERPROFILE\\.se`cruna\\policy.yaml",
		} {
			for _, place := range []string{"{path} C:/tmp/p", "C:/tmp/p {path}", "-Path:{path}", "-Destination:{path}", "-Path={path}", "-c{path}"} {
				command := program + " " + strings.ReplaceAll(place, "{path}", path)
				d, _ := ev.shell(t, "windows", "powershell", "interactive", command)
				if d.Decision != "blocked" || !strings.HasPrefix(d.RuleID, "builtin/") {
					t.Errorf("%q: %s by %s, want blocked by a built-in rule", command, d.Decision, d.RuleID)
				}
			}
		}
	}
}
