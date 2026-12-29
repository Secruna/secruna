// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package guard

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/secrets"
	"github.com/secruna/secruna/test/acceptance/guard/guardtest"
)

func customMarker() string { return "acmetk-" + strings.Repeat("12ab", 2) }

func customHome(t *testing.T, c client) *home {
	t.Helper()
	h := newHome(t, c, "enforce")
	p := append(guardtest.Baseline(t, "../../..", "enforce"), []byte("\nsecrets:\n  custom:\n    - {name: acme_ticket, regex: 'acmetk-[a-z0-9]{8}'}\n")...)
	guardtest.WriteFiles(t, map[string][]byte{filepath.Join(h.home, "policy.yaml"): p})
	return h
}

// The custom marker must be absent from the built-in set, otherwise a built-in
// redaction could hide a missing policy pattern. This exercises display redaction;
// custom-pattern detection in hook decisions is a separate property.
func TestCustomPatternExplain(t *testing.T) {
	m := customMarker()
	if got := secrets.Default().Redact(m, secrets.FormDisplay); got != m {
		t.Fatal("the custom marker now matches a built-in pattern")
	}
	bin := secrunaBinary(t)
	for _, c := range clients() {
		t.Run(c.name, func(t *testing.T) {
			report(t, customExplain(t, bin, customHome(t, c)))
		})
	}
	t.Run("negative-control-pattern-absent", func(t *testing.T) {
		if p := customExplain(t, bin, newHome(t, clients()[0], "enforce")); len(p) == 0 {
			t.Error("custom redaction check accepted a policy without the custom pattern")
		}
	})
}

func customExplain(t *testing.T, bin string, h *home) []string {
	t.Helper()
	m := customMarker()
	inputs := [][]string{
		{"--shell", "git status " + m},
		{"--mcp", "acme.create_issue", "--args", `{"title":"` + m + `","fields":{"note":"` + m + `"}}`},
	}
	// Codex has no native read or fetch tool.
	if h.c.name != "codex" {
		inputs = append(inputs, []string{"--read", filepath.Join(h.repo, m)}, []string{"--fetch", "https://example.com/?q=" + m})
	}
	before := snapshot(t, h.dir)
	var problems []string
	for _, input := range inputs {
		for _, format := range []string{"text", "json"} {
			args := append([]string{"guard", "explain", "--client", h.c.name, "--format", format}, input...)
			r := h.cli(t, bin, args...)
			if r.exit != 0 || !strings.Contains(r.stdout, "[REDACTED:custom:acme_ticket ") {
				problems = append(problems, input[0]+" "+format+": no successful custom-redacted trace")
			}
			if len(guardtest.Leaks(t, m, h.home, map[string]string{"stdout": r.stdout, "stderr": r.stderr})) != 0 {
				problems = append(problems, input[0]+" "+format+": custom marker leaked")
			}
		}
	}
	if len(changed(before, snapshot(t, h.dir))) != 0 {
		problems = append(problems, "custom explain changed files")
	}
	return problems
}
