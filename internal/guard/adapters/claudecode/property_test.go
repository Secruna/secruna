// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claudecode

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/action"
)

// allOutcomes are the outcomes of guard-runtime §3.1, an outcome of the post-execution
// golden files and one that does not exist.
func allOutcomes() []Outcome {
	return []Outcome{
		NoObjection, PreApprove, AskNative, DenyGrantNeeded, AllowByGrant, DenyWaiting, Deny, FailClosed, FailOpen,
		"log_only", "no_such_outcome", "",
	}
}

func allEvents() []string {
	return []string{EventPreToolUse, EventPostToolUse, EventPostToolUseFailure, EventSessionStart, EventConfigChange}
}

// corpus returns the Claude Code payloads of the fixture corpus by file name, with the secret
// templates of testdata/README.md replaced by synthetic values that are assembled from parts at
// run time, as that README allows, so that no secret-shaped literal is stored in the tree.
func corpus(tb testing.TB) map[string][]byte {
	tb.Helper()

	secrets := strings.NewReplacer(
		"{{secret:github_token:1}}", "gh"+"p_"+"0123456789abcdefghij"+"ABCDEFGHIJKLMNOP",
		"{{secret:github_token:2}}", "gh"+"p_"+"ZYXWVUTSRQPONMLKJIHG"+"fedcba9876543210",
		"{{secret:aws_access_key_id:1}}", "AK"+"IA"+"EXAMPLE"+"SYNTHET1C",
	)
	payloads := map[string][]byte{}
	err := filepath.WalkDir(payloadDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".json" {
			return err
		}
		raw, err := os.ReadFile(path) //nolint:gosec // G304: a fixture of this repository
		payloads[filepath.ToSlash(strings.TrimPrefix(path, payloadDir))] = []byte(secrets.Replace(string(raw)))
		return err
	})
	if err != nil || len(payloads) < 30 {
		tb.Fatalf("the corpus has %d payloads (error %v), want at least 30", len(payloads), err)
	}
	return payloads
}

// wantKind is the kind of every tool of guard-classification §3.1.
func wantKind(tool string) string {
	kinds := map[string]string{
		"Bash": "shell", "PowerShell": "shell",
		"Read": "file_read", "NotebookRead": "file_read", "Glob": "file_read", "Grep": "file_read", "LS": "file_read",
		"Write": "file_write", "Edit": "file_write", "MultiEdit": "file_write", "NotebookEdit": "file_write",
		"WebFetch": "net_fetch", "WebSearch": "net_fetch", "Agent": "subagent", "Task": "subagent",
	}
	if kind, ok := kinds[tool]; ok {
		return kind
	}
	if rest, ok := strings.CutPrefix(tool, "mcp__"); ok && rest != "" {
		return "mcp_call"
	}
	return "other"
}

// TestCorpusNormalisesToValidActions: every Claude Code payload of the fixture corpus decodes
// and normalises to an Action that validates against action-v1.schema.json, with the kind of
// guard-classification §3.1 (acceptance criterion 2).
func TestCorpusNormalisesToValidActions(t *testing.T) {
	t.Parallel()

	payloads := corpus(t)
	t.Logf("%d payloads of the corpus", len(payloads))
	for name, raw := range payloads {
		p, err := Decode(EventPreToolUse, raw, Options{})
		if err != nil || p.Handling != Evaluate {
			t.Errorf("%s: Decode: handling %q, error %v", name, p.Handling, err)
			continue
		}
		a, err := p.Action(testEnv(p.CWD))
		if err != nil {
			t.Errorf("%s: Action: %v", name, err)
			continue
		}
		if err := action.Validate(a); err != nil {
			t.Errorf("%s: not a valid secruna.action/v1: %v", name, err)
		}
		if a.NativeTool != p.ToolName || a.Client != Client || a.NativeEvent != EventPreToolUse {
			t.Errorf("%s: client %q, event %q, tool %q", name, a.Client, a.NativeEvent, a.NativeTool)
		}
		if a.Kind != wantKind(a.NativeTool) {
			t.Errorf("%s: tool %s has kind %q, want %q", name, a.NativeTool, a.Kind, wantKind(a.NativeTool))
		}
		checkMappedFields(t, raw, a)
	}
}

// checkMappedFields checks the default paths and subagent type of §3.1 independently
// of the mapping implementation, including the existing corpus examples.
func checkMappedFields(t *testing.T, raw []byte, a action.Action) {
	t.Helper()
	var p struct {
		Input map[string]json.RawMessage `json:"tool_input"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	switch a.NativeTool {
	case "Glob", "Grep":
		if _, present := p.Input["path"]; !present {
			if len(a.Paths) != 1 || a.Paths[0].Path != a.CWD || a.Paths[0].Op != "read" || a.PathsUnresolved {
				t.Errorf("%s: missing cwd default: paths %+v, unresolved %v", a.NativeTool, a.Paths, a.PathsUnresolved)
			}
		}
	case "Agent", "Task":
		var want string
		if v, present := p.Input["subagent_type"]; present {
			if err := json.Unmarshal(v, &want); err != nil {
				t.Fatal(err)
			}
			if a.Subagent == nil || a.Subagent.Type != want {
				t.Errorf("%s: subagent %+v, want type %q", a.NativeTool, a.Subagent, want)
			}
		}
	}
}

func TestMappingDefaultsAndSubagent(t *testing.T) {
	t.Parallel()
	for _, event := range []string{EventPreToolUse, EventPostToolUse, EventPostToolUseFailure} {
		for _, tool := range []string{"Glob", "Grep", "Agent", "Task"} {
			t.Run(event+"/"+tool, func(t *testing.T) {
				input := `{"pattern":"*.md","subagent_type":"reviewer"}`
				raw := []byte(`{"cwd":"/work/acme","tool_name":"` + tool + `","tool_input":` + input + `}`)
				p, err := Decode(event, raw, Options{})
				if err != nil {
					t.Fatal(err)
				}
				a, err := p.Action(testEnv(p.CWD))
				if err != nil {
					t.Fatal(err)
				}
				checkMappedFields(t, raw, a)
				if err := action.Validate(a); err != nil {
					t.Fatal(err)
				}
				wantHash, err := action.InputSHA256([]byte(input))
				if err != nil {
					t.Fatal(err)
				}
				if diff := cmp.Diff(wantHash, a.InputSHA256); diff != "" {
					t.Errorf("original input hash (-want +got):\n%s", diff)
				}
				wantFingerprint, err := action.Fingerprint(a)
				if err != nil || wantFingerprint != a.Fingerprint {
					t.Errorf("fingerprint %q, want %q (error %v)", a.Fingerprint, wantFingerprint, err)
				}
			})
		}
	}
}

func TestSubagentTypeFailsClosed(t *testing.T) {
	t.Parallel()
	for _, tool := range []string{"Agent", "Task"} {
		for _, value := range []string{`null`, `false`, `[]`, `{}`, `42`, `"` + strings.Repeat("x", 129) + `"`} {
			raw := []byte(`{"cwd":"/work/acme","tool_name":"` + tool + `","tool_input":{"subagent_type":` + value + `}}`)
			p, err := Decode(EventPreToolUse, raw, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if a, err := p.Action(testEnv(p.CWD)); err == nil || a.Kind != "" {
				t.Errorf("%s: malformed subagent type produced kind %q, error %v", tool, a.Kind, err)
			}
		}
	}
}

func TestPathDefaultOnlyWhenAbsent(t *testing.T) {
	t.Parallel()
	for _, tool := range []string{"Glob", "Grep"} {
		for _, path := range []string{`"src"`, `""`, `null`, `42`} {
			raw := []byte(`{"cwd":"/work/acme","tool_name":"` + tool + `","tool_input":{"path":` + path + `}}`)
			p, err := Decode(EventPreToolUse, raw, Options{})
			if err != nil {
				t.Fatal(err)
			}
			a, err := p.Action(testEnv(p.CWD))
			if err != nil {
				t.Fatal(err)
			}
			if path == `"src"` {
				if len(a.Paths) != 1 || a.Paths[0].Path != "/work/acme/src" || a.PathsUnresolved {
					t.Errorf("%s: explicit path changed: %+v", tool, a.Paths)
				}
			} else if len(a.Paths) != 0 || !a.PathsUnresolved {
				t.Errorf("%s: invalid path defaulted to cwd", tool)
			}
		}
	}
}

// TestNeverRewritesInput: no output of any event and outcome, for any payload of the corpus,
// carries rewritten input (guard-runtime §4 general rule 2), and every output is nothing or
// one JSON object followed by one newline (acceptance criterion 3).
func TestNeverRewritesInput(t *testing.T) {
	t.Parallel()

	messages := []string{"", "Secruna Guard: BLOCKED — Example reason (rule org/example). Do not retry."}
	n := 0
	for name, raw := range corpus(t) {
		for _, event := range allEvents() {
			// The message of a deny is built from the rule, never from the payload; the tool
			// name stands for payload text that reaches a message all the same.
			p, _ := Decode(event, raw, Options{})
			for _, outcome := range allOutcomes() {
				for _, message := range append(messages, p.ToolName) {
					out := Render(event, outcome, message)
					n++
					for _, forbidden := range []string{"updatedInput", "updated_input"} {
						if bytes.Contains(out.Stdout, []byte(forbidden)) || bytes.Contains(out.Stderr, []byte(forbidden)) {
							t.Fatalf("%s %s %s: the output contains %s", name, event, outcome, forbidden)
						}
					}
					checkOutput(t, event, outcome, out)
				}
			}
		}
	}
	if n == 0 {
		t.Fatal("no output was checked")
	}
}

// checkOutput checks what holds for every output: the exit code is 0 or 2, exit 2 writes the
// fail-closed message only, standard output is nothing or one JSON object of the documented
// members followed by one newline, and a post-execution or lifecycle event is silent.
func checkOutput(tb testing.TB, event string, outcome Outcome, out Output) {
	tb.Helper()

	silent := event != EventPreToolUse && slices.Contains(allEvents(), event)
	switch {
	case out.ExitCode == 2:
		if len(out.Stdout) != 0 || string(out.Stderr) != FailClosedMessage+"\n" {
			tb.Fatalf("%s %s: exit 2 with stdout %q and stderr %q", event, outcome, out.Stdout, out.Stderr)
		}
		if silent {
			tb.Fatalf("%s %s: a post-execution or lifecycle event exits 2", event, outcome)
		}
		return
	case out.ExitCode != 0 || len(out.Stderr) != 0:
		tb.Fatalf("%s %s: exit %d with stderr %q", event, outcome, out.ExitCode, out.Stderr)
	case len(out.Stdout) == 0:
		return
	case silent:
		tb.Fatalf("%s %s: a post-execution or lifecycle event writes %q", event, outcome, out.Stdout)
	}

	var doc struct {
		Specific *struct {
			Event    string `json:"hookEventName"`
			Decision string `json:"permissionDecision"`
			Reason   string `json:"permissionDecisionReason"`
		} `json:"hookSpecificOutput"`
	}
	dec := json.NewDecoder(bytes.NewReader(out.Stdout))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil || doc.Specific == nil || dec.More() || !bytes.HasSuffix(out.Stdout, []byte("}\n")) ||
		bytes.Count(out.Stdout, []byte("\n")) != 1 {
		tb.Fatalf("%s %s: stdout is not one object of the documented members and a newline: %q (%v)", event, outcome, out.Stdout, err)
	}
	if d := doc.Specific.Decision; doc.Specific.Event != EventPreToolUse || (d != "allow" && d != "ask" && d != "deny") {
		tb.Fatalf("%s %s: event %q, decision %q", event, outcome, doc.Specific.Event, d)
	}
}

// FuzzClaudeAdapter: no payload makes Decode, Action or Render panic, every output keeps the
// rules of checkOutput (acceptance criterion 4), and the members of an accepted object are those
// that encoding/json reads.
func FuzzClaudeAdapter(f *testing.F) {
	for _, raw := range corpus(f) {
		if len(raw) < 4<<10 {
			f.Add(raw, uint8(0), false)
		}
	}
	f.Add([]byte(`{"session_id":"s","cwd":"/work/acme","tool_name":"Bash","tool_input":{"command":"ls"},"tool_response":{"stdout":"x"},"duration_ms":4}`), uint8(1), false)
	f.Add([]byte(`{"session_id":"s","cwd":"/work/acme","tool_name":"Bash","tool_input":{"command":"ls"},"error":"x","is_interrupt":true}`), uint8(2), false)
	f.Add([]byte(`{"session_id":"s","cwd":"/work/acme","source":"startup"}`), uint8(3), false)
	f.Add([]byte(`{"source":"user_settings","file_path":"/home/alice/.claude/settings.json"}`), uint8(4), false)
	f.Add([]byte(`{"conversation_id":"c","cursor_version":"3.21.18","tool_name":"Shell","tool_input":{"command":"ls"}}`), uint8(0), true)
	f.Add([]byte(`{"timestamp":"2026-11-22T14:31:05Z","toolName":"bash"}`), uint8(0), false)
	f.Add([]byte(`[1,2`), uint8(0), false)

	f.Fuzz(func(t *testing.T, raw []byte, which uint8, nativeCursor bool) {
		if got, ok := objectMembers(raw); ok {
			var want map[string]json.RawMessage
			if err := json.Unmarshal(raw, &want); err != nil {
				t.Fatalf("members of a document that encoding/json refuses: %v", err)
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Fatalf("members (-encoding/json +got):\n%s", diff)
			}
		}
		event := append(allEvents(), "NoSuchEvent")[int(which)%(len(allEvents())+1)]
		p, err := Decode(event, raw, Options{NativeCursor: nativeCursor})
		if err == nil && (p.Handling == Evaluate || p.Handling == LogOutcome) {
			if a, err := p.Action(testEnv(p.CWD)); err == nil && (a.Client != Client || a.Kind == "") {
				t.Fatalf("an Action without client or kind: %q %q", a.Client, a.Kind)
			}
		}
		if err != nil && p.Handling != "" {
			t.Fatalf("an error with handling %q", p.Handling)
		}
		for _, outcome := range allOutcomes() {
			checkOutput(t, event, outcome, Render(event, outcome, string(raw)))
		}
	})
}
