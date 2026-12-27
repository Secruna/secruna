// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/hook"
)

const apProcessArg = "secruna-approver-process-helper"

// TestApprovalHookProcessGolden runs a whole hook process with its real timers, from the payload on
// standard input to the bytes on standard output, with this client over the fake Control's
// transport, and compares it with the hook-io examples. Only the display id and the expiry minute
// are the fake's own, and the unreachable example has the difference that the hook's
// TestApproverHookIOUnreachableGolden pins. With hold_s 1, an answer that comes after the local deadline of 2 s is heard,
// and a transport that never returns is ended by the watchdog at hold_s + 5 s (SEC-22).
func TestApprovalHookProcessGolden(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	expiry := regexp.MustCompile(`expires at \d\d:\d\d UTC`)
	for _, tc := range []struct {
		name, decision, hold, delay string
		least                       time.Duration
	}{
		{"claude-code-PreToolUse-allow_by_grant", "approved", "90s", "0s", 0},
		{"claude-code-PreToolUse-deny_waiting", "", "90s", "0s", 0},
		{"claude-code-PreToolUse-deny_approver_denied", "denied", "1s", "1200ms", 2400 * time.Millisecond},
		{"claude-code-PreToolUse-deny_waiting", "", "1s", "1h", 6 * time.Second}, // a payload that asks; the watchdog answers
		{"claude-code-PreToolUse-deny_unreachable", "down", "90s", "0s", 0},
		{"codex-PreToolUse-allow_by_grant", "approved", "90s", "0s", 0},
		{"codex-PreToolUse-deny_waiting", "", "90s", "0s", 0},
		{"cursor-preToolUse-allow_by_grant", "approved", "90s", "0s", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "examples", "guard", "hook-io", tc.name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var f struct {
				Client, Event string
				Stdin         json.RawMessage
				Expected      struct {
					Stdout, Stderr string
					ExitCode       int `json:"exit_code"`
				}
			}
			if err := json.Unmarshal(raw, &f); err != nil {
				t.Fatal(err)
			}
			if tc.decision == "down" {
				pinned := strings.Replace(f.Expected.Stdout, "approvers cannot be reached (rule team:payments/push-to-main-needs-lead)",
					"the approvers are unreachable at the moment (rule user/push-to-main-needs-lead)", 1)
				if pinned == f.Expected.Stdout {
					t.Fatal("the pinned difference no longer occurs in the example; compare it byte for byte")
				}
				f.Expected.Stdout = pinned
			}
			if tc.delay == "1h" {
				f.Expected.Stdout, f.Expected.ExitCode = "", 2
				f.Expected.Stderr = "Secruna Guard: BLOCKED — internal error, failing closed. Tell the user to run \"secruna guard doctor\".\n"
			}
			s, home := newAPTree(t), newSyncHome(t, syncVectors(t)["BV-01"].KeySet, nil, nil, "").home
			then := "then: {ask: {approvers: payments-leads, hold: " + tc.hold + "}}, reason: "
			for file, data := range map[string]string{
				"policy.yaml": "version: 1\nname: process\nmode: enforce\nrules:\n" +
					"  - {id: push-to-main-needs-lead, when: {kind: shell, class: publish}, " + then + "Push to a protected branch.}\n" +
					"  - {id: mcp-needs-lead, when: {kind: mcp_call}, " + then + "Calls to this tool need a lead.}\n" +
					"  - {id: ci-needs-lead, when: {kind: file_write, path_glob: [\"**/.github/workflows/**\"], path_not_in: guard}, " + then + "Writing CI definitions needs a lead.}\n",
			} {
				if err := errors.Join(os.MkdirAll(filepath.Dir(filepath.Join(home, file)), 0o700), os.WriteFile(filepath.Join(home, file), []byte(data), 0o600)); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, self, "-test.run=^TestApprovalHookProcessHelper$", "--", apProcessArg, f.Client, f.Event, home, tc.decision, tc.delay)
			cmd.Env = append(cmd.Environ(), "TMPDIR="+t.TempDir()) // the helper exits without its clean-up
			root := filepath.ToSlash(s.root)
			cmd.Stdin = strings.NewReader(strings.NewReplacer(`"file_path": "~"`, `"file_path": "`+root+`/.github/workflows/ci.yml"`, `"~"`, `"`+root+`"`).Replace(string(f.Stdin)))
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			start := time.Now()
			_ = cmd.Run() // the exit code is compared below
			if elapsed := time.Since(start); elapsed < tc.least {
				t.Errorf("answered after %v, want at least %v", elapsed, tc.least)
			}
			want := expiry.ReplaceAllString(strings.ReplaceAll(f.Expected.Stdout, "r_9QX4KM", "r_9QX4K1"), "expires at <t> UTC")
			got := expiry.ReplaceAllString(stdout.String(), "expires at <t> UTC")
			if got != want || stderr.String() != f.Expected.Stderr || cmd.ProcessState.ExitCode() != f.Expected.ExitCode {
				t.Errorf("answer (%q, %q, %d), want (%q, %q, %d)", got, stderr.String(), cmd.ProcessState.ExitCode(), want, f.Expected.Stderr, f.Expected.ExitCode)
			}
		})
	}
}

// apSlow answers each request after a delay, whatever the context of the request says.
type apSlow struct {
	http.RoundTripper
	delay time.Duration
}

func (s apSlow) RoundTrip(r *http.Request) (*http.Response, error) {
	time.Sleep(s.delay)
	return s.RoundTripper.RoundTrip(r)
}

// TestApprovalHookProcessHelper is the hook process of TestApprovalHookProcessGolden. The session
// signals of the machine that runs the tests are not passed on.
func TestApprovalHookProcessHelper(t *testing.T) {
	i := slices.Index(os.Args, apProcessArg)
	if i < 0 {
		return
	}
	args := os.Args[i+1:]
	delay, err := time.ParseDuration(args[4])
	if err != nil {
		t.Fatal(err)
	}
	f, a := newApprovalControl(t)
	f.home, f.now, a.Home = args[2], time.Now(), args[2]
	f.down = args[3] == "down"
	f.plan = []apPlan{{after: 500 * time.Millisecond, decision: args[3], comment: "Not before the release review."}}
	cfg := config(t)
	cfg.Now, cfg.Transport = f.Now, apSlow{f, delay}
	if a.Client, err = New(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	hook.MainWith([]string{"--client", args[0], "--event", args[1], "--home", args[2]}, func(string) string { return "" }, "0.1.0",
		func(context.Context, string, string) (hook.ApprovalFunc, error) {
			return func(ctx context.Context, q hook.ApprovalQuery) hook.ApprovalAnswer {
				return hook.ApprovalAnswer(a.Resolve(ctx, ApprovalQuery(q)))
			}, nil
		})
	t.Fatal("MainWith returned")
}
