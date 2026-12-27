// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Verify the transcript independently of suite's execution loop. Omitting that
// loop, feed(), or its host check must not yield an accepted CI transcript.
func TestEgressTranscript(t *testing.T) {
	const privacy = "| `secruna` | `secruna login` | configured Control origin | explicit | fields |\n| `secruna` | `secruna logout` | configured Control origin | explicit | fields |\n| `secruna` | `secruna scan` | none | — | — |\n| `secruna` | `secruna feed update` | `example.com` | explicit | GET |\n| `secruna` | `secruna --help` | none | — | — |\n| `secruna` | `secruna guard hook` | none | — | — |\n| `secruna` | " + otherInvocations + " | none | — | — |\n"
	var lines []string
	for _, key := range []string{"scan", "feed update", "--help", "login", "logout", otherInvocations} {
		commands, err := cases(key)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range commands {
			note := ""
			if key == "feed update" {
				note = " outside the recording proxy"
			}
			lines = append(lines, "case: secruna "+strings.Join(c.args, " ")+": 0 connections"+note)
			lines = append(lines, "case: secruna "+strings.Join(c.args, " ")+": "+executionNote(c))
		}
	}
	lines = append(lines, "secruna feed update: recorded hosts example.com:443 (documented)")
	// The approver-routed call and the hook corpus: one line per payload and policy, then the summary (TestHookTranscript has its controls).
	hook := guardTranscript(t, minHookPayloads)
	lines = append(lines, hook[len(hook)-minHookPayloads-2:]...)
	complete := strings.Join(lines, "\n") + "\n"
	for _, tc := range []struct {
		name, log string
		code      int
	}{
		{"complete", complete, 0},
		{"missing executions", strings.ReplaceAll(complete, "0 subsequent program executions", "unassessed executions"), 1},
		{"undocumented client allowance", strings.ReplaceAll(complete, "documented clients: claude,", "documented clients: sh, claude,"), 1},
		{"help only", "secruna --help: 0 connections\nsecruna scan --help: 0 connections\n", 1},
		{"discovery cannot replace scripted help", strings.ReplaceAll(complete, "case: secruna --help", "secruna --help"), 1},
		{"no proxy recording", strings.Join(lines[:len(lines)-1], "\n") + "\n", 1},
		{"undocumented host", strings.ReplaceAll(complete, "example.com:443", "other.test:443"), 1},
		{"empty host set", strings.ReplaceAll(complete, "example.com:443", ""), 1},
		{"unknown input", "not a transcript\n", 1},
		{"empty", "", 1},
		{"bomb", strings.Repeat("x", inputLimit+1), 1},
	} {
		t.Run(tc.name, func(t *testing.T) { verifyTranscriptCLI(t, privacy, tc.log, tc.code) })
	}
	// The catch-all row is required: without it the uncovered invocations
	// would lose their documented "contacts no host" statement unnoticed.
	t.Run("no catch-all row", func(t *testing.T) {
		withoutRow, _, _ := strings.Cut(privacy, "| `secruna` | "+otherInvocations)
		verifyTranscriptCLI(t, withoutRow, complete, 1)
	})
	// Every single invocation is necessary, including each scan flag case.
	for i := range lines {
		t.Run("omit "+lines[i], func(t *testing.T) {
			missing := slices.Delete(slices.Clone(lines), i, i+1)
			verifyTranscriptCLI(t, privacy, strings.Join(missing, "\n")+"\n", 1)
		})
	}
}

func verifyTranscriptCLI(t *testing.T, privacy, log string, want int) {
	t.Helper()
	dir := t.TempDir()
	for name, data := range map[string]string{"privacy.md": privacy, "egress.log": log} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out, errOut bytes.Buffer
	code := Main(context.Background(), []string{"-privacy", filepath.Join(dir, "privacy.md"), "-verify-log", filepath.Join(dir, "egress.log")}, &out, &errOut)
	if code != want {
		t.Fatalf("exit %d, want %d; stdout: %s; stderr: %s", code, want, &out, &errOut)
	}
}
