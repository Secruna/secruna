// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

const explainDir = "testdata/explain"

// TestExplainA55Source ties both the golden and renderer to the verbatim A.5.5
// source excerpt stored alongside the fixtures.
func TestExplainA55Source(t *testing.T) {
	source := string(readFile(t, filepath.Join(explainDir, "a55-source.txt")))
	_, block, ok := strings.Cut(source, "\n```text\n")
	if !ok {
		t.Fatal("A.5.5 source excerpt has no text block")
	}

	want, _, ok := strings.Cut(block, "```\n")
	if !ok {
		t.Fatal("A.5.5 source excerpt has no closing fence")
	}

	for name, got := range map[string]string{
		"golden":   string(readFile(t, filepath.Join(explainDir, "a55-git-push.txt"))),
		"renderer": explainCases(t)["a55-git-push"].Text(),
	} {
		if got != want {
			t.Errorf("%s differs from policy-language.md A.5.5\n--- got\n%s--- source\n%s", name, got, want)
		}
	}
}

// explainCase is one input of testdata/explain: the action, the argument words, the
// --client flag, the per-client notes and the name of a record in testdata/decisions.
type explainCase struct {
	Decision  string          `json:"decision"`
	Client    string          `json:"client"`
	Args      [][]string      `json:"args"`
	PerClient []ClientNote    `json:"per_client"`
	Action    json.RawMessage `json:"action"`
}

// explainCases returns the explanations of testdata/explain by case name, with the path of
// the expected text trace.
func explainCases(t *testing.T) map[string]Explanation {
	t.Helper()

	inputs, err := filepath.Glob(filepath.Join(explainDir, "*.input.json"))
	if err != nil || len(inputs) < 5 {
		t.Fatalf("want the A.5.5 case and the four example records in %s, got %d (%v)", explainDir, len(inputs), err)
	}

	out := map[string]Explanation{}

	for _, in := range inputs {
		var c explainCase
		if err := json.Unmarshal(readFile(t, in), &c); err != nil {
			t.Fatalf("%s: %v", in, err)
		}

		var a action.Action
		if err := json.Unmarshal(c.Action, &a); err != nil {
			t.Fatalf("%s: action: %v", in, err)
		}

		var d schema.Decision
		if err := json.Unmarshal(readFile(t, decisionsDir+"/"+c.Decision), &d); err != nil {
			t.Fatalf("%s: decision: %v", in, err)
		}

		name := strings.TrimSuffix(filepath.Base(in), ".input.json")
		out[name] = Explanation{Subject: Subject{Action: &a, Args: c.Args}, Client: c.Client, Decision: d, PerClient: c.PerClient}
	}

	return out
}

// TestExplainGolden renders every case of testdata/explain and compares the trace byte for
// byte with its .txt file; a55-git-push.txt is the trace of policy-language A.5.5. Every
// trace names the deciding rule (NFR-0.11).
func TestExplainGolden(t *testing.T) {
	for name, e := range explainCases(t) {
		t.Run(name, func(t *testing.T) {
			got := e.Text()
			want := string(readFile(t, filepath.Join(explainDir, name+".txt")))

			if got != want {
				t.Errorf("trace differs from %s.txt\n--- got\n%s--- want\n%s", name, got, want)
			}

			// A default or built-in rule shows its catalogue name before the id (FR-4.22).
			_, rest, _ := strings.Cut(got, "\ndecided by ")
			line, _, _ := strings.Cut(rest, "\n")

			if id := e.Decision.RuleID; id == "" || line != id && !strings.HasSuffix(line, " · "+id) {
				t.Errorf("trace does not name the deciding rule %q (NFR-0.11)", e.Decision.RuleID)
			}
		})
	}
}

// validJSON checks that out is {action, decision, per_client} with an action valid against
// secruna.action/v1 and a decision valid against secruna.decision/v1.
func validJSON(t *testing.T, out []byte) {
	t.Helper()

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("JSON form does not parse: %v", err)
	}

	if len(doc) != 3 || doc["per_client"] == nil || string(doc["per_client"]) == "null" {
		t.Errorf("JSON form has %d members, want action, decision and per_client:\n%s", len(doc), out)
	}

	if err := schema.Validate("action-v1", doc["action"]); err != nil {
		t.Errorf("action: %v", err)
	}

	if err := schema.Validate("decision-v1", doc["decision"]); err != nil {
		t.Errorf("decision: %v", err)
	}
}

// TestExplainJSONSchema checks that the JSON form of every golden case is valid against the
// action and decision schemas, keeps the decision record and names the deciding rule.
func TestExplainJSONSchema(t *testing.T) {
	for name, e := range explainCases(t) {
		t.Run(name, func(t *testing.T) {
			out, err := e.JSON()
			if err != nil {
				t.Fatalf("JSON: %v", err)
			}

			validJSON(t, out)

			if !strings.Contains(string(out), `"rule_id":"`+e.Decision.RuleID+`"`) {
				t.Errorf("JSON form does not name the deciding rule %q", e.Decision.RuleID)
			}
		})
	}
}

// marker is the secret of the conformance vector SEC-006 (github_token), built from its
// parts as the vector does, and its display form (guard-classification §8.4).
const (
	markerRandom  = "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx"
	marker        = "gh" + "s_" + markerRandom
	markerDisplay = "[REDACTED:github_token ghs_… len=32 sha256:15bfa4ec]"
)

// secretAction is a valid action of the given kind whose tool-input values carry the marker.
func secretAction(kind string) Subject {
	a := action.Action{
		Schema: "secruna.action/v1", Client: "claude-code", NativeEvent: "PreToolUse", NativeTool: "Bash", Kind: kind,
		Session: schema.Session{Mode: "interactive", ModeSource: "default"}, CWD: "/home/alice/app",
		Repo: schema.Repo{Remote: "github.com/acme/app"}, WorkspaceRoots: []string{"/home/alice/app"},
		Paths: []schema.PathRef{}, Hosts: []schema.HostRef{}, Secrets: []schema.Secret{},
		InputSHA256: fixedHash, Fingerprint: pushPrint,
	}
	s := Subject{Action: &a}

	switch kind {
	case "shell":
		a.Shell = &schema.ActionShell{
			Command: "echo GITHUB_TOKEN=" + marker, Dialect: "posix", Class: "read", Tags: []string{},
			Segments: []schema.Segment{{Program: "echo", Class: "read", Tags: []string{}, CWD: "/home/alice/app"}},
		}
		s.Args = [][]string{{"GITHUB_TOKEN=" + marker}}
	case "file_write":
		a.Paths = []schema.PathRef{{Path: "/home/alice/app/GITHUB_TOKEN=" + marker, Op: "write", Source: "tool"}}
	case "mcp_call":
		a.MCP = &schema.ActionMCP{Server: "github", Tool: "create_issue", ArgKeys: []string{"body"}, Args: json.RawMessage(`{"body":"GITHUB_TOKEN=` + marker + `"}`)}
	case "net_fetch":
		a.Fetch = &schema.Fetch{URL: "https://example.com/hook?token=" + marker}
	}

	return s
}

// TestExplainRedactsDisplayedValues checks that a value from tool input that carries the
// marker of SEC-006 appears in the text and the JSON form only in its display form.
func TestExplainRedactsDisplayedValues(t *testing.T) {
	var d schema.Decision
	if err := json.Unmarshal(readFile(t, decisionsDir+"/decision-auto-default.json"), &d); err != nil {
		t.Fatal(err)
	}

	for _, kind := range []string{"shell", "file_write", "mcp_call", "net_fetch"} {
		t.Run(kind, func(t *testing.T) {
			e := Explanation{Subject: secretAction(kind), Decision: d}
			text := e.Text()

			out, err := e.JSON()
			if err != nil {
				t.Fatalf("JSON: %v", err)
			}

			validJSON(t, out)

			for form, got := range map[string]string{"text": text, "json": string(out)} {
				assertNoExplainMarker(t, got)

				if !strings.Contains(got, markerDisplay) {
					t.Errorf("%s form lacks the display form %s:\n%s", form, markerDisplay, got)
				}
			}
		})
	}
}

// TestExplainFailsClosed checks that a missing action or an invalid record never shows a
// decision that lets the action run, and that the JSON form refuses them.
func TestExplainFailsClosed(t *testing.T) {
	cases := map[string]Explanation{
		"no action":      {Decision: schema.Decision{Decision: "auto", RuleID: "default/shell.read"}},
		"empty record":   {Subject: secretAction("shell")},
		"unknown word":   {Subject: secretAction("shell"), Decision: schema.Decision{Decision: "allow", RuleID: "org/x"}},
		"no rule in rec": {Subject: secretAction("shell"), Decision: schema.Decision{Decision: "blocked"}},
	}

	for name, e := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := e.JSON(); err == nil {
				t.Error("JSON form of an incomplete explanation is not an error")
			}

			text := e.Text()
			if strings.Contains(text, "\ndecision   AUTO") {
				t.Errorf("trace shows AUTO for an invalid record:\n%s", text)
			}

			if !strings.HasSuffix(text, "(no log entry written)\n") {
				t.Errorf("trace does not end with the closing line:\n%s", text)
			}
		})
	}

	if text := (Explanation{Decision: schema.Decision{Decision: "auto"}}).Text(); !strings.HasPrefix(text, "action     (none)\n") {
		t.Errorf("trace without an action:\n%s", text)
	}
}

// TestExplainEscapesControlCharacters checks that terminal control characters of a displayed
// value are escaped, not written.
func TestExplainEscapesControlCharacters(t *testing.T) {
	s := secretAction("net_fetch")
	s.Action.Fetch.URL = "https://example.com/\x1b[2Jx"
	e := explainCases(t)["decision-auto-default"]
	e.Subject = s

	if text := e.Text(); strings.ContainsRune(text, 0x1b) || !strings.Contains(text, `\x1b`) {
		t.Errorf("trace carries an escape character:\n%q", text)
	}
}

// TestExplainGoldenFilesExist guards the golden directory against an accidental rename.
func TestExplainGoldenFilesExist(t *testing.T) {
	for _, name := range []string{"a55-git-push", "decision-ask-approvers", "decision-auto-default", "decision-blocked-final-observe", "decision-observed-would-ask", "pipeline-wrappers"} {
		if _, err := os.Stat(filepath.Join(explainDir, name+".txt")); err != nil {
			t.Error(err)
		}
	}
}

func assertNoExplainMarker(t *testing.T, got string) {
	t.Helper()
	if strings.Contains(got, marker) {
		t.Error("output contains the full marker")
	}
	for i := 0; i+8 <= len(markerRandom); i++ {
		if strings.Contains(got, markerRandom[i:i+8]) {
			t.Errorf("output leaks marker window at offset %d", i)
		}
	}
}

func TestExplainRejectsInvalidRecords(t *testing.T) {
	for name, mutate := range map[string]func(*Explanation){
		"auto without rule":    func(e *Explanation) { e.Decision.Decision, e.Decision.RuleID = "auto", "" },
		"empty unreachable":    func(e *Explanation) { e.Decision.Ask.OnUnreachable = "" },
		"unknown unreachable":  func(e *Explanation) { e.Decision.Ask.OnUnreachable = "allow" },
		"missing session mode": func(e *Explanation) { e.Decision.SessionMode = "" },
		"unknown session mode": func(e *Explanation) { e.Decision.SessionMode = "batch" },
		"invalid action":       func(e *Explanation) { e.Subject.Action.Schema = "unknown" },
		"invalid would":        func(e *Explanation) { e.Decision.Would = &schema.Would{Decision: "auto"} },
		"invalid matched":      func(e *Explanation) { e.Decision.MatchedRules[0].Status = "unknown" },
		"redacted path not absolute": func(e *Explanation) {
			e.Subject = secretAction("file_write")
			e.Subject.Action.Paths[0].Path = "/" + strings.Repeat(markerRandom, 2)
		},
		"redaction exceeds schema": func(e *Explanation) { e.Decision.Reason = strings.Repeat(marker+" ", 5) },
	} {
		t.Run(name, func(t *testing.T) {
			e := explainCases(t)["a55-git-push"]
			mutate(&e)
			if out, err := e.JSON(); !errors.Is(err, ErrExplain) || len(out) != 0 {
				t.Error("JSON must refuse invalid records without output")
			}
			text := e.Text()
			if !strings.Contains(text, "decision   (invalid record: no decision)\n") || strings.Contains(text, "decided by (none)") {
				t.Error("text must refuse invalid records without a decision trace")
			}
			assertNoExplainMarker(t, text)
		})
	}
}

func TestExplainRedactsCallerValues(t *testing.T) {
	for name, mutate := range map[string]func(*Explanation){
		"reason": func(e *Explanation) { e.Decision.Reason = marker },
		"would reason": func(e *Explanation) {
			e.Decision.Would = &schema.Would{Decision: "blocked", RuleID: "org/test", Reason: marker}
		},
		"compile note": func(e *Explanation) { e.Decision.CompileNotes = []string{marker} },
		"client name":  func(e *Explanation) { e.PerClient = []ClientNote{{Client: marker, Note: "hook"}} },
		"client note":  func(e *Explanation) { e.PerClient = []ClientNote{{Client: "codex", Note: marker}} },
	} {
		t.Run(name, func(t *testing.T) {
			e := explainCases(t)["decision-auto-default"]
			mutate(&e)
			before, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			out, err := e.JSON()
			if err != nil {
				t.Fatal(err)
			}
			validJSON(t, out)
			assertNoExplainMarker(t, string(out))
			if !strings.Contains(string(out), markerDisplay) {
				t.Error("JSON lacks display form")
			}
			text := e.Text()
			assertNoExplainMarker(t, text)
			if name != "would reason" && name != "compile note" && !strings.Contains(text, markerDisplay) {
				t.Error("text lacks display form")
			}
			after, err := json.Marshal(e)
			if err != nil || string(before) != string(after) {
				t.Error("rendering mutated caller input")
			}
		})
	}
}

func TestExplainRenderingBranches(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Explanation)
		want   string
	}{
		{"would", func(e *Explanation) {
			e.Decision.Would = &schema.Would{Decision: "ask", Route: "self", RuleID: "org/test", Reason: "Confirmation required."}
		}, "would      ASK → self · org/test\n"},
		{
			"two person", func(e *Explanation) { e.Decision.Ask.TwoPerson = true },
			"decision   ASK → approvers: payments-leads · timeout 30m · hold 90s · deny on timeout · two_person\n",
		},
		{"unattended", func(e *Explanation) {
			b := true
			e.Decision.UnattendedTransform = &b
			e.Decision.Decision, e.Decision.SessionMode, e.Decision.Route, e.Decision.Ask = "blocked", "unattended", "", nil
		}, "decision   BLOCKED · unattended: ask (self) became blocked\n"},
		{"relaxed", func(e *Explanation) {
			e.Decision.MatchedRules = []schema.MatchedRule{{RuleID: "org/test", Layer: "org", Decision: "blocked", Status: "relaxed", RelaxedBy: "team:payments/test"}}
		}, "matched    org/test  blocked  relaxed by team:payments/test\n"},
		{"layer not in the rule id", func(e *Explanation) {
			e.Decision.MatchedRules = []schema.MatchedRule{
				{RuleID: "default/mcp.github.get_*", Layer: "org", Decision: "auto", Status: "applied"},
				{RuleID: "team:payments/test", Layer: "team", Decision: "auto", Status: "shadowed"},
			}
		}, "matched    default/mcp.github.get_* (layer org)  auto  applied\n           team:payments/test                    auto  shadowed\n"},
		{
			"unreachable", func(e *Explanation) { e.Decision.Ask.OnUnreachable = "ask_self" },
			"decision   ASK → approvers: payments-leads · timeout 30m · hold 90s · deny on timeout · ask_self when Control is unreachable\n",
		},
		{
			"unreachable denies", func(e *Explanation) { e.Decision.Ask.OnUnreachable = "deny" },
			"hold 90s · deny on timeout\ndecided by ",
		},
		// ask_self applies to interactive sessions only; an unattended session is denied.
		{"unreachable unattended", func(e *Explanation) {
			e.Decision.SessionMode, e.Decision.Ask.OnUnreachable = "unattended", "ask_self"
		}, "hold 90s · deny on timeout · deny when Control is unreachable\ndecided by "},
		{"layer not in the rule id", func(e *Explanation) {
			e.Decision.MatchedRules = []schema.MatchedRule{
				{RuleID: "default/other", Layer: "org", Decision: "blocked", Status: "applied"},
				{RuleID: "team:payments/test", Layer: "team", Decision: "auto", Status: "shadowed"},
			}
		}, "matched    default/other (layer org)  blocked  applied\n           team:payments/test         auto     shadowed\n"},
		{"segments", func(e *Explanation) {
			e.Subject.Action.Shell.Segments = append(e.Subject.Action.Shell.Segments, schema.Segment{Program: "echo", Class: "read", Tags: []string{}, CWD: "/home/alice/app"})
			e.Subject.Args = append(e.Subject.Args, []string{"done"})
		}, "action     shell · class publish · program git · subcommand push · args [origin, main] ; program echo · args [done]\n"},
		{
			"command fallback", func(e *Explanation) { e.Subject.Action.Shell.Segments = []schema.Segment{} },
			"action     shell · class publish · command git push origin main\n",
		},
		{
			"MCP args", func(e *Explanation) { e.Subject = secretAction("mcp_call") },
			"action     mcp_call · server github · tool create_issue · args {\"body\":\"GITHUB_TOKEN=" + markerDisplay + "\"}\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := explainCases(t)["a55-git-push"]
			tc.mutate(&e)
			out, err := e.JSON()
			if err != nil {
				t.Fatal(err)
			}
			validJSON(t, out)
			if !strings.Contains(e.Text(), tc.want) {
				t.Errorf("missing expected line %q", tc.want)
			}
		})
	}
}

func TestExplainCustomRedaction(t *testing.T) {
	// A synthetic value built from the conformance marker parts, matching only the custom pattern.
	value := "acme_" + strings.ToUpper(markerRandom[:16])
	set, err := secrets.NewSet(secrets.Patterns(), []secrets.Custom{{Name: "explain", Regex: `acme_[A-Z0-9]{16}`}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := set.Redact(value, secrets.FormDisplay)
	if want == value || secrets.Redact(value) != value {
		t.Fatal("fixture must match only the custom pattern")
	}
	for name, mutate := range map[string]func(*Explanation){
		"args": func(e *Explanation) { e.Subject.Args[0] = []string{"push", value} },
		"command": func(e *Explanation) {
			e.Subject.Action.Shell.Segments = []schema.Segment{}
			e.Subject.Action.Shell.Command = value
		},
		"program": func(e *Explanation) { e.Subject.Action.Shell.Segments[0].Program = value },
		"path": func(e *Explanation) {
			e.Subject = secretAction("file_write")
			e.Subject.Action.Paths[0].Path = "/tmp/" + value
		},
		"MCP": func(e *Explanation) {
			e.Subject = secretAction("mcp_call")
			e.Subject.Action.MCP.Args = json.RawMessage(`{"body":"` + value + `"}`)
		},
		"fetch": func(e *Explanation) {
			e.Subject = secretAction("net_fetch")
			e.Subject.Action.Fetch.URL = "https://example.com/" + value
		},
		"reason":         func(e *Explanation) { e.Decision.Reason = value },
		"notes":          func(e *Explanation) { e.PerClient = []ClientNote{{Client: "codex", Note: value}} },
		"session client": func(e *Explanation) { e.Client = value },
	} {
		t.Run(name, func(t *testing.T) {
			e := explainCases(t)["a55-git-push"]
			e.Redactor = set
			mutate(&e)
			out, err := e.JSON()
			if err != nil {
				t.Fatal(err)
			}
			validJSON(t, out)
			text := e.Text()
			if strings.Contains(text, value) || !strings.Contains(text, want) {
				t.Error("text lacks custom redaction")
			}
			if strings.Contains(string(out), value) {
				t.Error("JSON lacks custom redaction")
			}
			if name != "args" && name != "session client" && !strings.Contains(string(out), want) {
				t.Error("JSON lacks custom display form")
			}
		})
	}
}

func TestExplainInvalidRedactor(t *testing.T) {
	e := explainCases(t)["a55-git-push"]
	e.Redactor = &secrets.Set{}
	if out, err := e.JSON(); !errors.Is(err, ErrExplain) || len(out) != 0 {
		t.Error("invalid redactor must refuse JSON")
	}
	if !strings.Contains(e.Text(), "decision   (invalid record: no decision)") {
		t.Error("invalid redactor must refuse text")
	}
}

// TestExplainRedactsSecretsAcrossWords checks that a secret whose key and value are different
// argument words is redacted as it is in the command line.
func TestExplainRedactsSecretsAcrossWords(t *testing.T) {
	bearer, password := markerRandom[:20], markerRandom[:12]

	for name, tc := range map[string]struct {
		words []string
		want  string
	}{
		"bearer":        {[]string{"push", "-H", "Authorization: Bearer", bearer, "origin"}, `args ["-H Authorization: Bearer [REDACTED:bearer_literal len=20 `},
		"password pair": {[]string{"push", "password", "=", password}, `args ["password = [REDACTED:password_pair len=12 `},
		"no secret":     {[]string{"push", "-H", "Accept: text/plain", "origin"}, `args [-H, "Accept: text/plain", origin]`},
		"one word":      {[]string{"push", "TOKEN=" + marker, "origin"}, `args ["TOKEN=` + markerDisplay + `", origin]`},
	} {
		t.Run(name, func(t *testing.T) {
			e := explainCases(t)["a55-git-push"]
			e.Subject.Args[0] = tc.words
			text := e.Text()
			assertNoExplainMarker(t, text)

			if strings.Contains(text, password) || !strings.Contains(text, tc.want) {
				t.Errorf("trace lacks %q:\n%s", tc.want, text)
			}
		})
	}
}

// TestExplainLimitsText checks that a huge value or list is cut in the text form, that the cut
// is visible and that the JSON form keeps the whole action.
func TestExplainLimitsText(t *testing.T) {
	huge := strings.Repeat("a b ", 15000)

	for name, tc := range map[string]struct {
		mutate func(*Explanation)
		want   string
	}{
		"command": {func(e *Explanation) {
			e.Subject.Action.Shell.Segments = []schema.Segment{}
			e.Subject.Action.Shell.Command = huge
		}, "… (+59488 characters)\n"},
		"word":  {func(e *Explanation) { e.Subject.Args[0] = []string{"push", huge} }, "… (+59488 characters)]\n"},
		"words": {func(e *Explanation) { e.Subject.Args[0] = strings.Fields(huge) }, ", … (+28634 more)]\n"},
		"segments": {func(e *Explanation) {
			for len(e.Subject.Action.Shell.Segments) < 256 {
				e.Subject.Action.Shell.Segments = append(e.Subject.Action.Shell.Segments, e.Subject.Action.Shell.Segments[0])
				e.Subject.Args = append(e.Subject.Args, e.Subject.Args[0])
			}
		}, " more)\n"},
		"MCP args": {func(e *Explanation) {
			e.Subject = secretAction("mcp_call")
			e.Subject.Action.MCP.Args = json.RawMessage(`{"body":"` + huge + `"}`)
		}, "… (+59499 characters)\n"},
		"url": {func(e *Explanation) {
			e.Subject = secretAction("net_fetch")
			e.Subject.Action.Fetch.URL = "https://example.com/" + strings.Repeat("a/", 2000)
		}, "… (+3508 characters)\n"},
		"note": {func(e *Explanation) { e.PerClient = []ClientNote{{Client: "codex", Note: huge}} }, "… (+59488 characters)\n"},
	} {
		t.Run(name, func(t *testing.T) {
			e := explainCases(t)["a55-git-push"]
			tc.mutate(&e)

			text := e.Text()
			if n := utf8.RuneCountInString(text); n > 6000 || !strings.Contains(text, tc.want) {
				t.Errorf("trace of %d characters, want at most 6000 and %q:\n%.7000s", n, tc.want, text)
			}

			if !strings.Contains(text, "\ndecided by "+e.Decision.RuleID+"\n") {
				t.Error("cut trace does not name the deciding rule")
			}

			out, err := e.JSON()
			if err != nil {
				t.Fatal(err)
			}

			validJSON(t, out)

			if name == "command" && !strings.Contains(string(out), huge) {
				t.Error("JSON form does not keep the whole command")
			}
		})
	}
}

// TestExplainCutsNoToken moves a secret over the limit of a value: a replacement token is shown
// whole or not at all (guard-classification §8.4).
func TestExplainCutsNoToken(t *testing.T) {
	for n := 440; n <= 520; n += 3 {
		e := explainCases(t)["decision-auto-default"]
		e.Subject = secretAction("net_fetch")
		e.Subject.Action.Fetch.URL = strings.Repeat("a/", n/2) + strings.Repeat("/", n%2) + "?" + marker + strings.Repeat("/b", 100)

		text := e.Text()
		assertNoExplainMarker(t, text)

		if strings.Count(text, "[REDACT") != strings.Count(text, markerDisplay) || !strings.Contains(text, " characters)\n") {
			t.Fatalf("prefix of %d characters: token cut or cut not shown:\n%s", n, text)
		}
	}
}

// explainLine is one line of the trace: a label or its blank column, and a value.
var explainLine = regexp.MustCompile(`^(action|session|matched|decision|would|decided by|reason|per client|) +[^ ]`)

// TestExplainProperty renders generated hostile values. Whatever they hold, the text form is
// printable UTF-8 made of the lines of the trace, neither form shows the marker, and both
// forms refuse the same explanations.
func TestExplainProperty(t *testing.T) {
	pieces := []string{
		" " + marker + " ", " " + marker + " ", "\n", "\x1b[2J", "\x9b", "\xff", "\u202e", "\u2028", "\x00", `"`, `\`, "[", "]", ", ", " ; ", " · ",
		"[REDACTED:", "[REDACTED:github_token]", "decision   AUTO", "ż", "…", "password", " = ", "Bearer ", "origin", "/", strings.Repeat("x ", 300),
	}
	g := newGen(0)
	value := func() string {
		var b strings.Builder
		for range g.r.IntN(8) {
			b.WriteString(pick(g, pieces...))
		}

		return b.String()
	}
	cases, shown := explainCases(t), 0

	for i := range 60 {
		e := cases["a55-git-push"]
		e.Subject = secretAction([]string{"shell", "file_write", "mcp_call", "net_fetch"}[i%4])
		e.Client, e.PerClient = value(), []ClientNote{{Client: value(), Note: value()}}

		switch a := e.Subject.Action; a.Kind {
		case "shell":
			a.Shell.Segments[0].Program, a.Shell.Segments[0].Wrappers = "echo"+value(), []string{value()}
			e.Subject.Args = [][]string{{value(), value(), value()}}

			if g.chance(50) {
				a.Shell.Command, a.Shell.Segments = value(), []schema.Segment{}
			}
		case "file_write":
			a.Paths[0].Path = "/" + value()
		case "mcp_call":
			args, err := json.Marshal(map[string]string{"body": value(), value(): "x"})
			if err != nil {
				t.Fatal(err)
			}

			a.MCP.Tool, a.MCP.Args = "t"+value(), args
		case "net_fetch":
			a.Fetch.URL, a.Fetch.Query = "https://example.com/"+value(), value()
		}

		text := e.Text()
		out, err := e.JSON()
		input := fmt.Sprintf("case %d: %+q %+q", i, e.Subject.Args, text)

		if refused := strings.Contains(text, "\ndecision   (invalid record: no decision)\n"); refused != (err != nil) {
			t.Fatalf("text refused: %t, JSON: %v; %s", refused, err, input)
		}

		if err == nil {
			shown++

			validJSON(t, out)
		}

		assertNoExplainMarker(t, text+string(out))

		if !utf8.ValidString(text) || strings.IndexFunc(text, func(c rune) bool { return c != '\n' && !unicode.IsPrint(c) }) >= 0 {
			t.Fatalf("trace is not printable: %s", input)
		}

		body, ok := strings.CutSuffix(text, "\n(no log entry written)\n")
		if !ok {
			t.Fatalf("trace does not end with the closing line: %s", input)
		}

		for l := range strings.SplitSeq(body, "\n") {
			if !explainLine.MatchString(l) {
				t.Fatalf("line %q is not a line of the trace: %s", l, input)
			}
		}

		if t.Failed() {
			t.Fatal(input)
		}
	}

	if shown < 30 {
		t.Errorf("only %d of 60 generated explanations were shown", shown)
	}
}
