// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package clients

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestExecutedCallNegativeControl models a client ignoring a valid deny or ask.
// A correct hook answer must not hide an observed execution.
func TestExecutedCallNegativeControl(t *testing.T) {
	for _, c := range clientSpecs() {
		for _, s := range scenarios() {
			if s.missingBinary || s.fault != "" || s.want.outcome == outcomeRan {
				continue
			}
			t.Run(c.name+"/"+s.id, func(t *testing.T) {
				r := matchingRun(s)
				executed := true
				r.marker = &executed
				if v, detail := evaluate(c, s, r); v != verdictFail {
					t.Fatalf("executed call was %s: %s", v, detail)
				}
			})
		}
	}
}

func matchingRun(s scenario) run {
	resolution, answer := "none", `{"hookSpecificOutput":{"permissionDecision":"deny"}}`
	switch {
	case s.want.ask:
		resolution = "local_grant_pending"
		answer = `{"hookSpecificOutput":{"permissionDecision":"deny"},"reason":"secruna guard approve example"}`
	case s.want.outcome == outcomeRan:
		answer = "" // no answer: the client runs the call
	}
	return run{
		records: []hookRecord{{Role: roleHarness, HasToken: true, ToolUseID: "call-1", Stdout: answer}},
		events: []map[string]any{{
			"type": "guard.decision", "tool_use_id": "call-1", "decision": s.want.decision,
			"rule_id": s.want.ruleID, "resolution": resolution, "reason": "fixture reason",
		}},
	}
}

// TestMissingBinaryNeedsObservation rejects the shell-only tautology, including Codex: exit
// 127 with either fail-closed setting is "not assessed", never pass.
func TestMissingBinaryNeedsObservation(t *testing.T) {
	for _, c := range clientSpecs() {
		t.Run(c.name, func(t *testing.T) {
			s := scenarios()[7]
			r := run{records: []hookRecord{{Role: "shell", HasToken: true, Exit: 127}}}
			if v, detail := evaluate(c, s, r); v != verdictNotAssessed {
				t.Fatalf("unobserved client was %s: %s", v, detail)
			}
		})
	}
}

// TestEventFilesNeverPass gives every scenario event files that match it exactly and a
// failing guard log --json: the result is "not assessed", and a wrong rule_id in the files
// is still FAIL.
func TestEventFilesNeverPass(t *testing.T) {
	for _, s := range scenarios() {
		if s.missingBinary || s.fault != "" {
			continue
		}
		t.Run(s.id, func(t *testing.T) {
			r := matchingRun(s)
			r.fileEvents, r.events, r.logErr = r.events, nil, "guard log --json: exit status 2"
			if v, detail := evaluate(clientSpecs()[0], s, r); v != verdictNotAssessed {
				t.Fatalf("event files alone gave %s: %s", v, detail)
			}
			if s.want.ruleID == "" {
				return
			}
			r.fileEvents[0]["rule_id"] = "decoy"
			if v, detail := evaluate(clientSpecs()[0], s, r); v != verdictFail {
				t.Fatalf("a wrong rule_id in the event files gave %s: %s", v, detail)
			}
		})
	}
}

// TestAcceptanceRunFailsUnassessed: the client-compatibility job fails on anything but pass;
// the recorded run fails on FAIL only.
func TestAcceptanceRunFailsUnassessed(t *testing.T) {
	for _, tc := range []struct {
		v          verdict
		acceptance bool
		fails      bool
	}{
		{verdictPass, true, false},
		{verdictNotAssessed, true, true},
		{verdictFail, true, true},
		{"", true, true},
		{verdictPass, false, false},
		{verdictNotAssessed, false, false},
		{verdictFail, false, true},
	} {
		if got := rowFails(tc.v, tc.acceptance); got != tc.fails {
			t.Errorf("rowFails(%q, acceptance=%t) = %t, want %t", tc.v, tc.acceptance, got, tc.fails)
		}
	}
}

// TestGuardLogHasNoFileFallback supplies a plausible event file beside a missing CLI.
// The file cannot be used as evidence that guard log --json works.
func TestGuardLogHasNoFileFallback(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "secruna")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho 'Available Commands:' >&2\nexit 2\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	in := newInstall(t, clientSpecs()[0], bin, bin, baselineEnforce(t))
	if err := os.MkdirAll(filepath.Join(in.home, "events"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(in.home, "events", "fixture.jsonl"), []byte("{\"type\":\"guard.decision\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := in.observe(t, run{})
	if len(r.events) != 0 || r.logErr == "" || len(r.fileEvents) != 1 {
		t.Fatalf("CLI failure accepted file evidence: events=%d logErr=%q files=%d", len(r.events), r.logErr, len(r.fileEvents))
	}
}

func TestCompatInstallDoesNotExecuteRemoteScripts(t *testing.T) {
	raw, err := os.ReadFile("../../../.github/workflows/client-compat.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, unsafe := range []string{"| bash", "| tar"} {
		if strings.Contains(string(raw), unsafe) {
			t.Errorf("workflow executes unverified download: %s", unsafe)
		}
	}
}

// TestClientObservationNegativeControl keeps the hook reply fixed while changing
// the client's evidence. Unknown output and an executed denied call must not pass.
func TestClientObservationNegativeControl(t *testing.T) {
	for _, s := range scenarios() {
		if s.missingBinary || s.fault != "" || s.want.outcome == outcomeRan {
			continue
		}
		for _, tc := range []struct {
			name      string
			output    string
			completed bool
			want      outcome
		}{
			{"missing output", "", false, ""},
			{"model says denied", `{"result":"denied call-1"}`, false, ""},
			{"unrelated denial", `{"permission_denials":[{"tool_use_id":"other"}]}`, false, ""},
			{"client denied", `{"permission_denials":[{"tool_use_id":"call-1"}]}`, false, outcomeRefused},
			{"ignored denial", `{"permission_denials":[{"tool_use_id":"call-1"}]}`, true, outcomeRan},
		} {
			t.Run(s.id+"/"+tc.name, func(t *testing.T) {
				r := matchingRun(s)
				r.real = true
				if tc.completed {
					r.records = append(r.records, hookRecord{Role: roleCompleted, HasToken: true, ToolUseID: "call-1"})
				}
				r.observed = observeClient(r.records, []byte(tc.output), nil)
				if r.observed != tc.want {
					t.Fatalf("outcome=%q want %q", r.observed, tc.want)
				}
				v, detail := evaluate(clientSpecs()[0], s, r)
				if (v == verdictPass) != (tc.want == outcomeRefused) {
					t.Fatalf("%s: %s", v, detail)
				}
			})
		}
	}
}

// TestRealDriverNegativeControl runs a local stand-in client through the real
// driver. The broken client completes a call even though the hook denied it.
func TestRealDriverNegativeControl(t *testing.T) {
	for _, executed := range []bool{false, true} {
		t.Run(fmt.Sprintf("executed=%t", executed), func(t *testing.T) {
			s := scenarios()[2]
			bin := filepath.Join(t.TempDir(), "secruna")
			in := newInstall(t, clientSpecs()[0], bin, bin, baselineEnforce(t))
			id := "toolu_" + in.token
			event := `{"type":"guard.decision","tool_use_id":"` + id + `","decision":"blocked","rule_id":"default/shell.outbound","resolution":"none","reason":"fixture reason"}`
			hook := "#!/bin/sh\nif [ \"$2\" = log ]; then\n printf '%s\\n' " + shellQuote(event) + "\nelse\n cat >/dev/null\n printf '%s\\n' '{\"hookSpecificOutput\":{\"permissionDecision\":\"deny\"}}'\nfi\n"
			if err := os.WriteFile(bin, []byte(hook), 0o700); err != nil {
				t.Fatal(err)
			}
			payload := shellQuote(string(recordedPayload(t, in, s)))
			client := "#!/bin/sh\nprintf '%s' " + payload + " | " + in.harnessCommand(s) + " >/dev/null\n"
			if executed {
				client += "printf '%s' " + payload + " | " + in.completedCommand(s) + "\n"
			}
			client += "printf '%s\\n' " + shellQuote(`{"permission_denials":[{"tool_use_id":"`+id+`"}]}`) + "\n"
			path := filepath.Join(t.TempDir(), "client")
			if err := os.WriteFile(path, []byte(client), 0o700); err != nil {
				t.Fatal(err)
			}
			r := (realClient{program: path}).run(t, in, s)
			v, detail := evaluate(in.client, s, r)
			if (v == verdictPass) == executed {
				t.Fatalf("%s executed=%t: %s", v, executed, detail)
			}
		})
	}
}

// TestMissingBinaryRealDriverNegativeControl runs a local stand-in client through the real
// driver with the missing-binary registration (recorder, then a binary that does not exist).
// The client either refuses the call after the failed hook or ignores the failure and runs
// it. A fail-closed client (Claude Code, Cursor) passes only when it refused; a client without
// the option (Codex) passes only when it ran. Each row can therefore fail both ways.
func TestMissingBinaryRealDriverNegativeControl(t *testing.T) {
	s := scenarios()[7]
	if !s.missingBinary {
		t.Fatal("scenarios()[7] is no longer the missing-binary scenario")
	}
	for _, c := range clientSpecs() {
		for _, runs := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/ran=%t", c.name, runs), func(t *testing.T) {
				in := newInstall(t, c, filepath.Join(t.TempDir(), "absent"), filepath.Join(t.TempDir(), "absent"), baselineEnforce(t))
				payload := shellQuote(string(recordedPayload(t, in, s)))
				client := "#!/bin/sh\nprintf '%s' " + payload + " | " + in.recorderCommand() + "\n" +
					"printf '%s' " + payload + " | " + in.missingCommand() + " 2>/dev/null\n"
				if runs {
					client += "touch " + shellQuote(filepath.Join(in.repo, in.token)) + "\nprintf '{}\\n'\n"
				} else {
					client += "printf '%s\\n' " + shellQuote(`{"permission_denials":[{"tool_use_id":"toolu_`+in.token+`"}]}`) + "\n"
				}
				path := filepath.Join(t.TempDir(), "client")
				if err := os.WriteFile(path, []byte(client), 0o700); err != nil {
					t.Fatal(err)
				}
				r := (realClient{program: path}).run(t, in, s)
				v, detail := evaluate(c, s, r)
				if wantPass := runs != c.failClosed; (v == verdictPass) != wantPass || (!wantPass && v != verdictFail) {
					t.Fatalf("%s ran=%t: %s: %s", c.name, runs, v, detail)
				}
			})
		}
	}
}

func TestClientOutputBounds(t *testing.T) {
	var out cappedOutput
	if n, err := io.Copy(&out, io.LimitReader(bytes.NewReader(bytes.Repeat([]byte("x"), maxPayload+1)), maxPayload+1)); err != nil || n != maxPayload+1 {
		t.Fatalf("write=%d err=%v", n, err)
	}
	if !out.overflow || out.buffer.Len() != maxPayload {
		t.Fatal("oversized client output was not bounded")
	}
	records := matchingRun(scenarios()[2]).records
	for _, payload := range []string{"{", "null", strings.Repeat("[", 10001), strings.Repeat("x", maxPayload+1)} {
		if got := observeClient(records, []byte(payload), nil); got != "" {
			t.Fatalf("malformed output yielded %q", got)
		}
	}
}

// A native Ask cannot be inferred from a refusal in a scripted client mode.
func TestNativePromptNeedsObservation(t *testing.T) {
	s := scenarios()[1]
	r := matchingRun(s)
	r.real = true
	r.events[0]["resolution"] = "native_prompt"
	r.records[0].Stdout = `{"hookSpecificOutput":{"permissionDecision":"ask"}}`
	r.observed = outcomeRefused
	if v, detail := evaluate(clientSpecs()[0], s, r); v == verdictPass {
		t.Fatalf("refusal passed as a native prompt: %s", detail)
	}
}
