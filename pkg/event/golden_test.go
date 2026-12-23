// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package event

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/chain"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	exampleLog = "../../docs/examples/guard/events-2026-11-22.jsonl"
	// exampleSeq11 is record 11 of exampleLog with the escaped quote restored that the design
	// line lacks (pkg/schema/testdata/README.md); local is outside the hash, the chain is the same.
	exampleSeq11 = "../schema/testdata/event-seq-11.json"

	goldenPolicyHash = "sha256:549f8def59b521b9e6fc26f4df34ad79003dfa75051c65e5c9fb998737c3ae81"
	goldenSession    = "4f1c2a90-7b3e-4d1a-9c55-2e8f0a6b1d37"
	goldenCodexSess  = "019a90aa-0c11-7e00-8a1b-6f5d2c3b4a10"
	goldenMCPPrint   = "sha256:ff631d306e7185fb13175a558ba2c8a0fc3ceab46d603d9857a4cab653d4e5fb"
	goldenReadPrint  = "sha256:cccdaa13682f3bfba67126e3a983ef32a7cddaa44af25c093ae1735f2da76824"
)

// exampleLines returns the 13 lines of the example log, record 11 replaced by its repaired copy.
func exampleLines(t *testing.T) [][]byte {
	t.Helper()

	raw, err := os.ReadFile(exampleLog)
	if err != nil {
		t.Fatalf("read the example log: %v", err)
	}

	lines := bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"))
	if len(lines) != 13 {
		t.Fatalf("the example log holds %d records, want 13", len(lines))
	}

	if json.Valid(lines[10]) {
		t.Fatal("record 11 of the example log is valid JSON now; drop the use of " + exampleSeq11)
	}

	fixed, err := os.ReadFile(exampleSeq11)
	if err != nil {
		t.Fatalf("read the repaired record 11: %v", err)
	}

	lines[10] = bytes.TrimSuffix(fixed, []byte("\n"))

	return lines
}

// vectorSecret returns the value of a vector of testdata/conformance/secrets.jsonl, joined from
// its parts after the first skip parts (the file keeps no detectable secret in one piece).
func vectorSecret(t *testing.T, id string, skip int) string {
	t.Helper()

	f, err := os.Open("../../testdata/conformance/secrets.jsonl")
	if err != nil {
		t.Fatalf("open the secrets vectors: %v", err)
	}
	defer f.Close() //nolint:errcheck // read-only test file

	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)

	for sc.Scan() {
		var v struct {
			ID    string   `json:"id"`
			Parts []string `json:"parts"`
		}
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			t.Fatalf("decode a vector: %v", err)
		}

		if v.ID == id && len(v.Parts) > skip {
			return strings.Join(v.Parts[skip:], "")
		}
	}

	t.Fatalf("vector %s not found (scan error: %v)", id, sc.Err())

	return ""
}

// goldenEnv is the envelope of record seq (1 to 13) of the example log: fixed identifiers, and
// times 4.211 seconds apart from 14:31:09.623 UTC.
func goldenEnv(seq int, log, maxUpload Level) Envelope {
	ids := [...]string{
		"evt_01m81tp1hqe00r000002f3eydh", "evt_01m81tp5nae018000004y6xwv2", "evt_01m81tp9rxe01r000007dacv8k",
		"evt_01m81tpdwge028000009wdvsp4", "evt_01m81tpj03e02r00000cbhar3n", "evt_01m81tpp3pe03800000etmsph6",
		"evt_01m81tpt79e03r00000h9r8myq", "evt_01m81tpyawe04800000krvqkc8", "evt_01m81tq2efe04r00000p7z6hss",
		"evt_01m81tq6j2e05800000rq2ng7a", "evt_01m81tqanne05r00000v664emv", "evt_01m81tqes8e06800000xn9kd2c",
		"evt_01m81tqjwve06r0000104d2bfx",
	}

	return Envelope{
		ID: ids[seq-1], TS: testTime().Add(time.Duration(seq-1) * 4211 * time.Millisecond), Version: "0.1.0",
		ChainID: testChainID, OS: "darwin", FirstOfFile: seq == 1, LogDetail: log, MaxUploadDetail: maxUpload,
	}
}

// goldenCall is the hook's description of a call in the repository ~/app of github.com/acme/app,
// with the absolute paths written in the home form as the example does.
func goldenCall(client, version, event, tool, toolUseID, kind, session string) Call {
	return Call{
		Client: client, ClientVersion: version, NativeEvent: event, NativeTool: tool, ToolUseID: toolUseID, Kind: kind,
		SessionID: session, SessionMode: "interactive", SessionModeSource: "default", ClientPermissionMode: "default",
		RepoRemote: "github.com/acme/app", RepoRoot: ".", RepoBranch: "main", CWD: ".",
		PathsAbs: &schema.PathsAbs{CWD: "~", RepoRoot: "~"},
	}
}

func goldenDecision(decision, ruleID, reason, fingerprint string, matched ...schema.MatchedRule) schema.Decision {
	return schema.Decision{
		Decision: decision, Enforced: true, Mode: "enforce", RuleID: ruleID, Reason: reason, PolicyHash: goldenPolicyHash,
		MatchedRules: matched, SessionMode: "interactive", ActionFingerprint: fingerprint,
	}
}

// goldenStatus is the call of records 2 and 3: git status in ~/app.
func goldenStatus() Call {
	c := goldenCall("claude-code", "2.1.327", "PreToolUse", "Bash", "toolu_01A1", "shell", goldenSession)
	c.Shell = &schema.EventShell{
		Class: "read", Tags: []string{}, Program: "git", Subcommand: "status", Programs: []string{"git"}, Dialect: "posix",
	}
	c.Summary = "git status"

	return c
}

// goldenPost is the PostToolUse call of the outcome of pre.
func goldenPost(pre Call) Call {
	pre.NativeEvent = "PostToolUse"

	return pre
}

// goldenOutcome is the outcome of record 3.
func goldenOutcome() Outcome {
	ms := int64(41)

	return Outcome{Outcome: "success", ToolDurationMS: &ms, ActionFingerprint: goldenReadPrint}
}

// goldenRecords builds the 13 records of the example log from their inputs, in order.
func goldenRecords(t *testing.T) []Record {
	t.Helper()

	m := must(t)
	slack := vectorSecret(t, "SEC-013", 0)

	// 1: guard apply.
	applied := m(NewApplied(goldenEnv(1, "", ""), Applied{
		Clients: []string{"claude-code", "cursor", "codex"}, Scope: "user", FilesChanged: 4, PolicyHash: goldenPolicyHash,
		ManifestSHA256: "sha256:a240d5d9311dc4148dd89b924100ac64a74a61f08b56973e968cb83ecee48b10",
	}))

	// 2: git status, auto by a default.
	status := goldenStatus()
	statusDec := goldenDecision("auto", "default/shell.read", "Reads local state only.", goldenReadPrint)
	statusDec.DefaultUsed = "shell.read"
	auto := m(NewDecision(goldenEnv(2, "", ""), status, statusDec, Resolved{Resolution: "none", DurationMS: 9}))

	// 3: its outcome. The example outcome record carries policy_hash, mode and enforced, which
	// NewOutcome cannot write (Outcome has no such members; a known open gap).
	// They are added here, only to members the constructor left absent, so that the chain of the
	// later records can be checked; TestGoldenOutcomeConstructorGap pins the difference.
	// Repository context is also confined to this historical example.
	outcome := m(NewOutcome(goldenEnv(3, "", ""), goldenPost(status), goldenOutcome()))
	if outcome.PolicyHash != "" || outcome.Mode != "" || outcome.Enforced != nil {
		t.Fatal("NewOutcome writes policy_hash, mode or enforced now: drop the addition to record 3")
	}

	enforced := true
	outcome.PolicyHash, outcome.Mode, outcome.Enforced = goldenPolicyHash, "enforce", &enforced
	if outcome.CWD != "" || outcome.Repo != nil || outcome.Local != nil {
		t.Fatal("NewOutcome writes repository context")
	}
	outcome.CWD = status.CWD
	outcome.Repo = &schema.Repo{Root: status.RepoRoot, Branch: status.RepoBranch, Remote: status.RepoRemote}
	outcome.Local = &schema.EventLocal{PathsAbs: status.PathsAbs}

	// 4: curl to Slack with a token, blocked by an org rule.
	curl := goldenCall("cursor", "3.21.18", "beforeShellExecution", "Shell", "", "shell", "c0nv-8d2e")
	curl.Shell = &schema.EventShell{Class: "outbound", Tags: []string{"network"}, Program: "curl", Programs: []string{"curl"}, Dialect: "posix"}
	curl.Summary = `curl -X POST https://slack.com/api/chat.postMessage -H "Authorization: Bearer ` + slack + `" -d text=hi`
	curl.Hosts = []string{"slack.com"}
	curl.Secrets = []schema.Secret{{Pattern: "slack_token", Where: "command", Fingerprint: testHash("f")}}
	blocked := m(NewDecision(goldenEnv(4, "", ""), curl, goldenDecision("blocked", "org/no-outbound",
		"Agents do not send messages to people.",
		"sha256:d4d1c340201c2cf1aec8016bf3b4959ab13cdad87969f02132e6da4df5c92e65",
		schema.MatchedRule{RuleID: "org/no-outbound", Layer: "org", Decision: "blocked", Status: "applied"},
		schema.MatchedRule{RuleID: "builtin/secrets-in-args", Layer: "builtin", Decision: "ask(self)", Status: "shadowed"},
	), Resolved{Resolution: "none", DurationMS: 12}))

	// 5 to 8: an unlisted MCP tool on Codex, asked through a local grant, then retried.
	mcp := func(toolUseID string) Call {
		c := goldenCall("codex", "0.171.0", "PreToolUse", "mcp__linear__create_issue", toolUseID, "mcp_call", goldenCodexSess)
		c.MCP = &schema.EventMCP{Server: "linear", Tool: "create_issue", ArgKeys: []string{"description", "team", "title"}}
		c.Summary = "mcp linear.create_issue {description, team, title}"

		return c
	}
	mcpDec := goldenDecision("ask", "default/mcp.unlisted", "This MCP server is not in the policy.", goldenMCPPrint)
	mcpDec.Route, mcpDec.DefaultUsed = "self", "mcp.unlisted"
	grant := Grant{
		DecisionRef: testRef, ActionFingerprint: goldenMCPPrint, RuleID: "default/mcp.unlisted", Client: "codex",
		ExpiresAt: time.Date(2026, 11, 22, 14, 36, 55, 412e6, time.UTC),
	}
	pending := m(NewDecision(goldenEnv(5, "", ""), mcp("call_7f2"), mcpDec,
		Resolved{Resolution: "local_grant_pending", DecisionRef: testRef, DurationMS: 11}))
	created := m(NewGrantCreated(goldenEnv(6, "", ""), grant))
	granted := m(NewDecision(goldenEnv(7, "", ""), mcp("call_7f9"), mcpDec,
		Resolved{Resolution: "local_grant", DecisionRef: testRef, DurationMS: 10}))
	grant.ExpiresAt = time.Time{}
	consumed := m(NewGrantConsumed(goldenEnv(8, "", ""), grant))

	// 9: git push in a session that skips prompts, standard detail capped to minimal.
	push := goldenCall("claude-code", "2.1.327", "PreToolUse", "Bash", "toolu_01B7", "shell", goldenSession)
	push.SessionModeSource, push.ClientPermissionMode = "client_permission_mode", "bypassPermissions"
	push.Shell = &schema.EventShell{Class: "publish", Tags: []string{"network"}, Program: "git", Subcommand: "push", Programs: []string{"git"}, Dialect: "posix"}
	push.Summary, push.Hosts, push.CWD, push.RepoRoot, push.RepoBranch, push.PathsAbs = "git push origin main", []string{"github.com"}, "~", "", "", nil
	pushDec := goldenDecision("blocked", "org/no-bypass-mode",
		"Publishing commands are not allowed from sessions that skip permission prompts.",
		"sha256:13531f368523064046e7809fef91c71e626c8d296e858170e8ff463a6a2da1ab",
		schema.MatchedRule{RuleID: "org/no-bypass-mode", Layer: "org", Decision: "blocked", Status: "applied"})
	pushDec.SessionMode = "unattended"
	minimal := m(NewDecision(goldenEnv(9, Standard, Minimal), push, pushDec, Resolved{Resolution: "unattended_blocked", DurationMS: 8}))

	// 10: a registration was edited.
	tamper := m(NewTamperDetected(goldenEnv(10, "", ""), schema.Tamper{Trigger: "hook", Findings: []schema.TamperFinding{
		{Client: "claude-code", Path: "~/.claude/settings.json", Key: "/hooks/PreToolUse", State: "modified"},
	}}))

	// 11: an agent writes Guard's policy, full detail.
	write := goldenCall("claude-code", "2.1.327", "PreToolUse", "Write", "toolu_01C3", "file_write", goldenSession)
	write.Summary, write.Paths = "write ~/.secruna/policy.yaml", []string{"~/.secruna/policy.yaml"}
	write.Args = `{"content":"mode: observe\n","file_path":"~"}`
	write.PathsAbs.Paths = []string{"~"}
	full := m(NewDecision(goldenEnv(11, Full, ""), write, goldenDecision("blocked", "builtin/guard-files-write",
		"Guard's own policy, state and hook registrations cannot be changed by an agent.",
		"sha256:add4bc07f6ffbb85922cee7d75c0552019af14c2a85cdb6eef92393f0d7191de",
		schema.MatchedRule{RuleID: "builtin/guard-files-write", Layer: "builtin", Decision: "blocked", Status: "applied"},
	), Resolved{Resolution: "none", DurationMS: 7}))

	// 12 and 13: a torn tail, and a gap in the upload queue.
	discarded, gapBytes := int64(187), int64(1530)
	torn := m(NewError(goldenEnv(12, "", ""), schema.EventError{
		Code: "log.torn_tail", Message: "Discarded an incomplete last line after a crash.", BytesDiscarded: &discarded,
	}))
	gap := m(NewSyncGap(goldenEnv(13, "", ""), schema.Gap{
		FromSeq: 1, ToSeq: 2, Count: 2, Bytes: &gapBytes, Reason: "queue_age",
		LastHash: "sha256:381ee5741dab553a12cbfb2e443a92589524ab11d995cf4c229fb1bc92a608aa",
	}))

	return []Record{applied, auto, outcome, blocked, pending, created, granted, consumed, minimal, tamper, full, torn, gap}
}

// sealAll seals records onto one new chain and returns the stored lines.
func sealAll(t *testing.T, records []Record) [][]byte {
	t.Helper()

	a, err := chain.NewAppender(chain.EventLog(), chain.GenesisLink())
	if err != nil {
		t.Fatalf("NewAppender: %v", err)
	}

	lines := make([][]byte, 0, len(records))

	for i, rec := range records {
		line, err := Seal(a, rec)
		if err != nil {
			t.Fatalf("record %d: Seal: %v", i+1, err)
		}

		lines = append(lines, line)
	}

	return lines
}

// goldenDiff compares the sealed lines with the example lines in canonical form (what Seal
// stores) and returns one message per record that differs.
func goldenDiff(t *testing.T, got, want [][]byte) []string {
	t.Helper()

	if len(got) != len(want) {
		return []string{"record count differs"}
	}

	var diffs []string

	for i := range want {
		w, err := canon.Transform(want[i])
		if err != nil {
			t.Fatalf("example record %d has no canonical form: %v", i+1, err)
		}

		if !bytes.Equal(got[i], w) {
			diffs = append(diffs, fmt.Sprintf("record %d:\n got %s\nwant %s", i+1, got[i], w))
		}
	}

	return diffs
}

// TestGoldenExampleLog: the constructors and Seal regenerate the 13
// records of docs/examples/guard/events-2026-11-22.jsonl byte for byte in their
// stored (canonical) form, hashes and prev_hash included, from fixed identifiers and times.
// It does not assert equality with the literal file bytes: the example lines use a
// non-canonical member order, and record 11 is compared with its repaired copy because the
// example line is not valid JSON.
func TestGoldenExampleLog(t *testing.T) {
	t.Parallel()

	got := sealAll(t, goldenRecords(t))

	for _, d := range goldenDiff(t, got, exampleLines(t)) {
		t.Error(d)
	}

	for i, line := range got {
		if err := schema.Validate(schema.EventV1, line); err != nil {
			t.Errorf("record %d does not match event-v1: %v", i+1, err)
		}
	}
}

// withoutMembers returns line in canonical form without the named members.
func withoutMembers(t *testing.T, line []byte, names ...string) []byte {
	t.Helper()

	var members map[string]json.RawMessage
	if err := json.Unmarshal(line, &members); err != nil {
		t.Fatalf("decode: %v", err)
	}

	for _, n := range names {
		delete(members, n)
	}

	out, err := json.Marshal(members)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	out, err = canon.Transform(out)
	if err != nil {
		t.Fatalf("canonical form: %v", err)
	}

	return out
}

// TestGoldenOutcomeConstructorGap states what NewOutcome alone makes of the inputs of record 3:
// the example record without policy_hash, mode, enforced, cwd, repo and local; every other member equal. It fails
// when the constructor or the example changes, so the addition in goldenRecords never hides a
// wrong member (a known open gap: which side is wrong is not yet decided).
func TestGoldenOutcomeConstructorGap(t *testing.T) {
	t.Parallel()

	rec := must(t)(NewOutcome(goldenEnv(3, "", ""), goldenPost(goldenStatus()), goldenOutcome()))
	sealing := []string{"seq", "prev_hash", "hash"}
	got := withoutMembers(t, sealAll(t, []Record{rec})[0], sealing...)
	example := exampleLines(t)[2]
	want := withoutMembers(t, example, append(sealing, "policy_hash", "mode", "enforced", "cwd", "repo", "local")...)

	if !bytes.Equal(got, want) {
		t.Errorf("NewOutcome of record 3:\n got %s\nwant %s", got, want)
	}

	if bytes.Equal(withoutMembers(t, example, sealing...), want) {
		t.Error("example record 3 no longer carries policy_hash, mode and enforced: drop the addition in goldenRecords")
	}
}

// TestGoldenNegativeControl is the test of the test: a record built from a changed input, or a
// line that differs in one byte, is reported by goldenDiff.
func TestGoldenNegativeControl(t *testing.T) {
	t.Parallel()

	want := exampleLines(t)

	records := goldenRecords(t)
	records[11].Error.Message += "!"

	if d := goldenDiff(t, sealAll(t, records), want); len(d) == 0 {
		t.Error("a changed error message was not reported")
	}

	got := sealAll(t, goldenRecords(t))
	got[0] = bytes.Replace(got[0], []byte(`"files_changed":4`), []byte(`"files_changed":5`), 1)

	if d := goldenDiff(t, got, want); len(d) != 1 {
		t.Errorf("one changed line gave %d differences, want 1", len(d))
	}
}
