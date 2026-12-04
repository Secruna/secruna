// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package native

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// controlArgv is a command no mapping denies: a checker that forbids it forbids everything.
var controlArgv = []string{"git", "status"} //nolint:gochecknoglobals // a constant list

// execPolicy runs "codex execpolicy check" (codex notes §2.2) on the generated rules
// for every argv of the mapping, which must be forbidden, and for controlArgv, which must not.
// Without codex on PATH the row is "not run", and a failure with -native.real.
func execPolicy(t *testing.T, n nativeFile, argvs [][]string) (string, string) {
	t.Helper()
	codex, err := exec.LookPath("codex")
	if err != nil {
		if realRun() {
			return resultFail, "codex is not on PATH, so codex execpolicy check cannot run"
		}
		return resultNotRun, "codex is not on PATH; codex execpolicy check runs with -native.real or where codex is installed"
	}
	rules := filepath.Join(t.TempDir(), "secruna.rules")
	if err := os.WriteFile(rules, []byte(n.text), 0o600); err != nil {
		t.Fatal(err)
	}
	var checked []string
	for _, argv := range argvs {
		d, err := codexDecision(t.Context(), codex, rules, argv)
		if err != nil || d != "forbidden" {
			return resultFail, fmt.Sprintf("%s: decision %q (%v), want forbidden", strings.Join(argv, " "), d, err)
		}
		checked = append(checked, strings.Join(argv, " "))
	}
	if d, err := codexDecision(t.Context(), codex, rules, controlArgv); err != nil || d == "forbidden" {
		return resultFail, fmt.Sprintf("control %s: decision %q (%v), want not forbidden", strings.Join(controlArgv, " "), d, err)
	}
	return resultPass, "forbidden: " + strings.Join(checked, ", ") + "; " + strings.Join(controlArgv, " ") + " not forbidden"
}

// codexDecision is the strictest "decision" in the JSON that codex execpolicy check prints, or
// "none" when no rule matched (JSON without a decision). Output that is not JSON is an error.
func codexDecision(ctx context.Context, codex, rules string, argv []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, codex, append([]string{"execpolicy", "check", "--rules", rules, "--"}, argv...)...)
	out, err := cmd.Output()
	if cmd.ProcessState == nil {
		return "", fmt.Errorf("codex did not run: %w", err)
	}
	var v any
	if json.Unmarshal(out, &v) != nil {
		return "", errors.New("codex execpolicy check printed no JSON")
	}
	found := decisions(v)
	switch {
	case len(found) == 0:
		return "none", nil
	case containsString(found, "forbidden"):
		return "forbidden", nil
	}
	return found[0], nil
}

// decisions collects the string values of every "decision" member, depth first.
func decisions(v any) []string {
	var out []string
	switch v := v.(type) {
	case map[string]any:
		if d, ok := v["decision"].(string); ok {
			out = append(out, d)
		}
		for _, x := range v {
			out = append(out, decisions(x)...)
		}
	case []any:
		for _, x := range v {
			out = append(out, decisions(x)...)
		}
	}
	return out
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
