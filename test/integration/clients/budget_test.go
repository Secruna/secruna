// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package clients

import (
	"os"
	"strings"
	"testing"
	"time"
)

// TestAskIsTheGrantInScriptedModes pins the Ask resolution per client. The suite drives
// Claude Code and the Cursor CLI in print mode and Codex from recorded payloads; none of these
// modes is a native_prompt row of internal/guard/adapters/nativeprompt.yaml (print mode
// reports an ask as a denial, the Cursor CLI does not enforce an imported ask, Codex runs the
// call), so an Ask must resolve to the out-of-band grant on every client and a native prompt
// is a regression, whether the client shows it or not.
func TestAskIsTheGrantInScriptedModes(t *testing.T) {
	for _, c := range clientSpecs() {
		for _, s := range scenarios() {
			if !s.want.ask {
				continue
			}
			t.Run(c.name+"/"+s.id, func(t *testing.T) {
				if v, detail := evaluate(c, s, matchingRun(s)); v != verdictPass {
					t.Fatalf("out-of-band grant was %s: %s", v, detail)
				}
				for _, real := range []bool{false, true} {
					r := matchingRun(s)
					r.events[0]["resolution"] = "native_prompt"
					r.records[0].Stdout = `{"hookSpecificOutput":{"permissionDecision":"ask"}}`
					r.real, r.observed = real, outcomeAsked
					if v, detail := evaluate(c, s, r); v != verdictFail {
						t.Fatalf("native prompt (real=%t) was %s: %s", real, v, detail)
					}
				}
			})
		}
	}
}

// TestRecordedOutcomeIsLabelled: on recorded payloads the client outcome is derived from the
// hook's answer, not observed, and the summary detail says so.
func TestRecordedOutcomeIsLabelled(t *testing.T) {
	s := scenarios()[2]
	_, detail := evaluate(clientSpecs()[2], s, matchingRun(s))
	if !strings.Contains(detail, "client(modelled)=refused") {
		t.Fatalf("recorded outcome not labelled as modelled: %s", detail)
	}
	r := matchingRun(s)
	r.real, r.observed = true, outcomeRefused
	if _, detail := evaluate(clientSpecs()[0], s, r); !strings.Contains(detail, " client=refused") {
		t.Fatalf("observed outcome labelled as modelled: %s", detail)
	}
}

// TestWorkflowTimeoutBudget: the go test -timeout of the clients suite covers every real run
// at its bound plus a margin, so the summary written by t.Cleanup is never lost to the test
// binary's timeout panic; the job's timeout-minutes covers every suite's -timeout. The broken
// copy with the former 80m budget is the negative control.
func TestWorkflowTimeoutBudget(t *testing.T) {
	raw, err := os.ReadFile("../../../.github/workflows/client-compat.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(raw)
	if msg := checkTimeoutBudget(workflow); msg != "" {
		t.Fatal(msg)
	}
	var broken []string
	for line := range strings.SplitSeq(workflow, "\n") {
		if before, rest, ok := strings.Cut(line, "-timeout "); ok && strings.Contains(line, "./test/integration/clients/") {
			_, after, _ := strings.Cut(rest, " ")
			line = before + "-timeout 80m " + after
		}
		broken = append(broken, line)
	}
	if checkTimeoutBudget(strings.Join(broken, "\n")) == "" {
		t.Fatal("negative control: an 80m clients budget was accepted")
	}
}

// budgetMargin is the time a real run needs beyond its client runs: the build, the installs
// and the summary.
const budgetMargin = 10 * time.Minute

func checkTimeoutBudget(workflow string) string {
	need := time.Duration(len(scenarios())*realClientCount())*realRunTimeout + budgetMargin
	clients := clientsTimeout(workflow)
	if clients < need {
		return "clients suite -timeout " + minutes(clients) + " is below the worst case " + minutes(need)
	}
	var sum time.Duration
	for line := range strings.SplitSeq(workflow, "\n") {
		sum += lineTimeout(line)
	}
	if job := jobTimeout(workflow); job < sum+budgetMargin {
		return "job timeout-minutes " + minutes(job) + " is below the suites' total " + minutes(sum+budgetMargin)
	}
	return ""
}

func minutes(d time.Duration) string { return strings.TrimSuffix(d.String(), "0s") }

func clientsTimeout(workflow string) time.Duration {
	for line := range strings.SplitSeq(workflow, "\n") {
		if strings.Contains(line, "./test/integration/clients/") {
			return lineTimeout(line)
		}
	}
	return 0
}

// lineTimeout is the -timeout of a "tools/go test" line, 0 for any other line.
func lineTimeout(line string) time.Duration {
	if !strings.Contains(line, "tools/go test") {
		return 0
	}
	_, rest, ok := strings.Cut(line, "-timeout ")
	if !ok {
		return 0
	}
	d, err := time.ParseDuration(strings.Fields(rest)[0])
	if err != nil {
		return 0
	}
	return d
}

// jobTimeout is the timeout-minutes of the first job (clients); 0 when absent.
func jobTimeout(workflow string) time.Duration {
	_, rest, ok := strings.Cut(workflow, "\n    timeout-minutes: ")
	if !ok {
		return 0
	}
	d, err := time.ParseDuration(strings.Fields(rest)[0] + "m")
	if err != nil {
		return 0
	}
	return d
}
