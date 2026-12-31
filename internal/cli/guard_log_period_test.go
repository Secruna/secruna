// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/pkg/schema"
)

// runGuardReport runs guard report on home with p as the current policy.
func runGuardReport(t *testing.T, home string, p devicePolicy, args ...string) (int, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := 0
	c := guardReportCommand(t.Context(), &stdout, &stderr, &code, func() (reportDevice, error) {
		return reportDevice{Home: home, Now: logNow, Policy: func(context.Context) devicePolicy { return p }}, nil
	})
	c.SetArgs(args)
	if err := c.Execute(); err != nil {
		code = ExitUsage
	}
	return code, stdout.String()
}

// TestGuardLogPeriodBounds: a record at the instant of --since is in the period and one at the
// instant of --until is not, as in guard report.
func TestGuardLogPeriodBounds(t *testing.T) {
	t.Parallel()
	home := writeSynthLog(t, synthDay())
	code, out, _ := runGuardLog(t, home, nil, "--since", "2026-11-22T09:00:00Z", "--until", "2026-11-22T10:00:00Z")
	if code != ExitOK || !strings.Contains(out, "protect-secrets") || strings.Contains(out, "publish-default") {
		t.Errorf("exit %d, out:\n%s", code, out)
	}
}

// TestGuardLogRecordInLaterFile: the log keeps a record in its newest file when the time of the
// record is of an earlier day (two hooks at midnight, a clock set back). guard log and guard report
// still find it by its time.
func TestGuardLogRecordInLaterFile(t *testing.T) {
	t.Parallel()
	home := writeSynthLog(t, []logEntry{
		{time.Date(2026, 11, 23, 0, 0, 1, 0, time.UTC), "codex", "shell", "ask", "next-day", "make next", true},
		{logNow().Add(-time.Hour), "codex", "shell", "ask", "late-rule", "make late", true},
	})
	if filepath.Base(newestDayFile(t, home)) != "2026-11-23.jsonl" {
		t.Fatal("the late record did not stay in the newest file")
	}
	code, out, _ := runGuardLog(t, home, nil, "--until", "2026-11-22T12:00:00Z")
	if code != ExitOK || !strings.Contains(out, "late-rule") || strings.Contains(out, "next-day") {
		t.Errorf("log: exit %d, out:\n%s", code, out)
	}
	code, out = runGuardReport(t, home, devicePolicy{})
	if code != ExitOK || !strings.Contains(out, "1 total") || !strings.Contains(out, "late-rule") {
		t.Errorf("report: exit %d, out:\n%s", code, out)
	}
}

// TestGuardLogFollowShortened: records removed from the followed file while following are reported
// on standard error with exit 1, once, and records written afterwards are still printed.
func TestGuardLogFollowShortened(t *testing.T) {
	t.Parallel()
	later, err := json.Marshal(schema.Event{Type: "guard.decision", TS: "2026-11-22T12:00:01.000Z", Client: "codex", Decision: "ask", RuleID: "late-rule", Summary: "make late"})
	if err != nil {
		t.Fatal(err)
	}
	for name, shorten := range map[string]func(path string) error{
		"truncated": func(path string) error { return os.Truncate(path, 0) },
		"replaced":  func(path string) error { return os.WriteFile(path, append(slices.Clone(later), '\n'), 0o600) },
		"removed":   os.Remove,
	} {
		home := writeSynthLog(t, synthDay()[:2])
		path := newestDayFile(t, home)
		if name == "removed" { // with the older file gone too, no daily file is left
			if err := os.Remove(filepath.Join(home, "events", "2026-11-20.jsonl")); err != nil {
				t.Fatal(err)
			}
		}
		polls := 0
		sleep := func(context.Context, time.Duration) error {
			polls++
			switch polls {
			case 1:
				return shorten(path)
			case 3:
				if name == "replaced" {
					return nil
				}
				return os.WriteFile(path, append(slices.Clone(later), '\n'), 0o600)
			case 5:
				return context.Canceled
			}
			return nil
		}
		code, out, errOut := runGuardLog(t, home, sleep, "--follow")
		if code != ExitFindings || strings.Count(errOut, "secruna guard log --verify") != 1 || strings.Count(out, "make late") != 1 {
			t.Errorf("%s: exit %d, stderr %q, out:\n%s", name, code, errOut, out)
		}
	}
}

// TestGuardLogFollowInitiallyEmpty reads every file created before the first poll, including a
// file rotated before polling starts.
func TestGuardLogFollowInitiallyEmpty(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	polls := 0
	sleep := func(context.Context, time.Duration) error {
		polls++
		if polls > 1 {
			return context.Canceled
		}
		dir := filepath.Join(home, "events")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, day := range []string{"2026-11-22", "2026-11-23"} {
			line := `{"type":"guard.decision","ts":"` + day + `T12:00:00Z","decision":"ask","rule_id":"` + day + `"}` + "\n"
			if err := os.WriteFile(filepath.Join(dir, day+".jsonl"), []byte(line), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return nil
	}
	code, out, errOut := runGuardLog(t, home, sleep, "--follow", "--json")
	if code != ExitOK || strings.Count(out, `"type":"guard.decision"`) != 2 {
		t.Errorf("exit %d, stderr %q, out %q; want both records", code, errOut, out)
	}
}

// TestGuardReportPolicyName: the heading names the current policy when the last decision was made
// under it, and shows the hash of the policy of that decision when it was another one.
func TestGuardReportPolicyName(t *testing.T) {
	t.Parallel()
	f := newExplainFixture(t, readTestdata(t, "a55-user.yaml"))
	current := reportPolicy(t.Context(), f.dev)
	if current.Name != "alice" || current.Hash == "" {
		t.Fatalf("current policy %q, hash %q; want alice and a hash", current.Name, current.Hash)
	}
	for hash, want := range map[string]string{
		current.Hash:                         "policy alice (enforce)",
		"sha256:" + strings.Repeat("ab", 32): "policy abababababab (enforce)",
	} {
		home := t.TempDir()
		if err := os.MkdirAll(filepath.Join(home, "events"), 0o700); err != nil {
			t.Fatal(err)
		}
		line, err := json.Marshal(schema.Event{
			Type: "guard.decision", TS: "2026-11-22T09:00:00.000Z", Client: "codex", Decision: "auto", Mode: "enforce", RuleID: "r", PolicyHash: hash,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, "events", "2026-11-22.jsonl"), append(line, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, out := runGuardReport(t, home, current); code != ExitOK || !strings.Contains(out, want) {
			t.Errorf("exit %d, want %q in:\n%s", code, want, out)
		}
	}
}

// TestReportPolicyRepoSubdirectory: in a subdirectory of a repository, guard report reads the
// trusted policy of the repository root, as the hook does there.
func TestReportPolicyRepoSubdirectory(t *testing.T) {
	t.Parallel()
	f := newExplainFixture(t, readTestdata(t, "a55-user.yaml"))
	repoPolicy := []byte("version: 1\nname: payments\nmode: enforce\nrules:\n  - {id: no-push, when: {kind: shell, program: git, subcommand: push}, then: blocked, reason: \"No push.\"}\n")
	path, sub := state.PolicyPath(f.repo), filepath.Join(f.repo, "cmd", "api")
	for _, dir := range []string{filepath.Dir(path), sub} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, repoPolicy, 0o600); err != nil {
		t.Fatal(err)
	}
	store := state.TrustStore{Home: f.dev.Home, Now: f.dev.Now, Log: func(context.Context, string, string, string) error { return nil }}
	if _, err := store.Trust(t.Context(), f.repo, "", repoPolicy, state.TrustLint{}); err != nil {
		t.Fatal(err)
	}
	atRoot := reportPolicy(t.Context(), f.dev)
	f.dev.Cwd = sub
	if !slices.Contains(atRoot.Rules, "repo/no-push") {
		t.Fatalf("rule ids at the root %q lack the repository rule", atRoot.Rules)
	}
	if diff := cmp.Diff(atRoot, reportPolicy(t.Context(), f.dev)); diff != "" {
		t.Errorf("policy in a subdirectory (-root +subdirectory):\n%s", diff)
	}
}
