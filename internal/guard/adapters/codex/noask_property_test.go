// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package codex

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// allOutcomes returns the outcomes of guard-runtime §3.1 and values that are not outcomes.
func allOutcomes() []Outcome {
	return []Outcome{
		NoObjection, PreApprove, AskNative, DenyGrantNeeded, AllowByGrant, DenyWaiting, Deny, FailClosed, FailOpen,
		"", "ask", "allow", "log_only", "unknown",
	}
}

// sequence is a 64-bit linear congruential sequence from a fixed seed (Knuth's MMIX
// constants): the property test is reproducible without a random source of the standard
// library. Signed overflow wraps in Go.
type sequence struct{ state int64 }

// IntN returns a number in [0, n) for n > 0; the small modulo bias does not matter here.
func (s *sequence) IntN(n int) int {
	s.state = s.state*6364136223846793005 + 1442695040888963407
	return int((s.state >> 33 & 0x7fffffff) % int64(n))
}

// randomMessage is a message as the hook builds it (it always starts with "Secruna Guard: "),
// followed by random text with quotes, escapes, the word ask and non-ASCII runes.
func randomMessage(r *sequence) string {
	parts := []string{"ask", `"ask"`, "\\", `"`, "deny", "—", "\n", "<", "&", "d_7K2M4Q", " ", "é", "\u2028"}
	var b strings.Builder
	b.WriteString("Secruna Guard: ")
	for range r.IntN(12) {
		b.WriteString(parts[r.IntN(len(parts))])
	}
	b.WriteString(".") // as every §3.2 text; a trailing quote would end the JSON string in `"ask"`
	return b.String()
}

// corpus returns the stdin of every Codex payload of the corpus and of the golden set.
func corpus(t *testing.T) [][]byte {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(corpusDir, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no Codex corpus: %v", err)
	}
	var out [][]byte
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, raw)
	}
	golden, _ := filepath.Glob(filepath.Join(hookIODir, "codex-*.json"))
	for _, f := range golden {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var g struct {
			Stdin json.RawMessage `json:"stdin"`
		}
		if err := json.Unmarshal(raw, &g); err != nil {
			t.Fatal(err)
		}
		out = append(out, g.Stdin)
	}
	return out
}

// TestNoAskProperty: for every payload of the Codex corpus and random outcomes and messages,
// the output never holds "ask" (guard-runtime §4.3, §22 row 4). A permission answer is a
// deny with exit 0; fail_closed and every unknown outcome exit 2 with nothing on standard
// output; everything else writes nothing.
func TestNoAskProperty(t *testing.T) {
	t.Parallel()

	r := &sequence{state: 248}
	outcomes := allOutcomes()
	env := testEnv()
	for _, stdin := range corpus(t) {
		var head struct {
			Event string `json:"hook_event_name"`
		}
		if err := json.Unmarshal(stdin, &head); err != nil {
			t.Fatal(err)
		}
		p, err := Decode(head.Event, stdin)
		if err != nil {
			t.Fatalf("Decode of a corpus payload (%s): %v", head.Event, err)
		}
		if _, err := p.Action(env); err != nil {
			t.Fatalf("Action of a corpus payload (%s, %s): %v", head.Event, p.ToolName, err)
		}
		for range 200 {
			event := []string{head.Event, EventPostToolUse, EventSessionStart, "Stop", ""}[r.IntN(5)]
			outcome, message := outcomes[r.IntN(len(outcomes))], randomMessage(r)
			out := Render(event, outcome, message)
			checkNoAsk(t, event, outcome, message, out)
		}
	}
}

func checkNoAsk(t *testing.T, event string, outcome Outcome, message string, out Output) {
	t.Helper()
	if bytes.Contains(out.Stdout, []byte(`"ask"`)) || bytes.Contains(out.Stderr, []byte(`"ask"`)) {
		t.Fatalf("Render(%q, %q, %q) holds \"ask\": %q", event, outcome, message, out.Stdout)
	}
	switch {
	case out.ExitCode == 2:
		if len(out.Stdout) != 0 || string(out.Stderr) != FailClosedMessage+"\n" {
			t.Fatalf("Render(%q, %q): exit 2 with stdout %q stderr %q", event, outcome, out.Stdout, out.Stderr)
		}
	case out.ExitCode != 0:
		t.Fatalf("Render(%q, %q): exit code %d", event, outcome, out.ExitCode)
	case len(out.Stdout) > 0:
		var ans struct {
			Specific struct {
				Event    string `json:"hookEventName"`
				Decision string `json:"permissionDecision"`
				Reason   string `json:"permissionDecisionReason"`
			} `json:"hookSpecificOutput"`
		}
		if err := json.Unmarshal(out.Stdout, &ans); err != nil || ans.Specific.Decision != "deny" ||
			ans.Specific.Event != EventPreToolUse || ans.Specific.Reason != message || event != EventPreToolUse {
			t.Fatalf("Render(%q, %q) = %q, want a PreToolUse deny with the message", event, outcome, out.Stdout)
		}
	}
}
