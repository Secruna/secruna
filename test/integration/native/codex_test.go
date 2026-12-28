// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package native

import (
	"bytes"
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

// codexDecision reads the aggregate decision of a successful checker invocation.
// Only an explicit empty matchedRules array without a decision means no match.
// Unknown shapes fail the probe; nested decisions are not aggregate decisions.
func codexDecision(ctx context.Context, codex, rules string, argv []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, codex, append([]string{"execpolicy", "check", "--rules", rules, "--"}, argv...)...)
	var out checkerOutput
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("codex execpolicy check failed: %w", err)
	}
	var result struct {
		Decision     json.RawMessage   `json:"decision"`
		MatchedRules []json.RawMessage `json:"matchedRules"`
	}
	if json.Unmarshal(out.data.Bytes(), &result) != nil || result.MatchedRules == nil {
		return "", errors.New("codex execpolicy check printed an unsupported result")
	}
	if len(result.Decision) == 0 && len(result.MatchedRules) == 0 {
		return "none", nil
	}
	var decision string
	if json.Unmarshal(result.Decision, &decision) == nil {
		switch decision {
		case "allow", "prompt", "forbidden":
			return decision, nil
		}
	}
	return "", errors.New("codex execpolicy check printed no recognized aggregate decision")
}

// checkerOutput bounds stdout even when the checker is broken.
type checkerOutput struct{ data bytes.Buffer }

func (b *checkerOutput) Write(p []byte) (int, error) {
	if len(p) > (1<<20)-b.data.Len() {
		return 0, errors.New("codex execpolicy check output exceeds 1 MiB")
	}
	return b.data.Write(p)
}
