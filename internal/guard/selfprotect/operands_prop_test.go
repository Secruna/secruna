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
		"/etc/secruna/policy.yaml", "~/.secruna", "~/.secruna/state/grants/g1", "~/.secruna/control/device.key.json",
	}
}

// positions place the path as an operand: first and last positional word, option value in
// both spellings, key=value, directory option, and output redirection.
func positions() []string {
	return []string{"P /tmp/x", "/tmp/x P", "--file=P", "-fP", "-f P", "of=P", "-C P", "x > P", "-r /tmp/a P /tmp/b"}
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
