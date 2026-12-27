// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/policies"
)

func res(id, client, date, decision string) result {
	return result{ID: id, Client: client, Event: "PreToolUse", Date: date, outcome: outcome{Decision: decision, RuleID: "r"}}
}

// TestBuildEvidenceCountsGroupsAndMedian: corpus size, days, per-client counts, blocks and asks
// by label (unlabelled when the label file has no entry), undecided calls, and the median of the
// asks per UTC day, where a day without asks counts as zero.
func TestBuildEvidenceCountsGroupsAndMedian(t *testing.T) {
	t.Parallel()

	results := []result{
		res("a1", "claude-code", "2026-11-02", "ask"), res("a2", "claude-code", "2026-11-02", "ask"),
		res("c1", "claude-code", "2026-11-02", "auto"),
		res("b1", "cursor", "2026-11-03", "blocked"), res("c2", "claude-code", "2026-11-03", "auto"),
		res("a3", "codex", "2026-11-04", "ask"), res("u1", "claude-code", "2026-11-04", ""),
		res("a4", "claude-code", "2026-11-05", "ask"), res("a5", "claude-code", "2026-11-05", "ask"),
		res("a6", "claude-code", "2026-11-05", "ask"),
	}
	labels := map[string]string{"b1": "illegitimate", "a1": "expected", "a2": "noise", "a3": "noise", "zz": "legitimate"}

	got := buildEvidence(results, labels, evidenceMeta{Date: "2026-11-30", Template: "baseline", TemplateHash: "sha256:00", Mode: "enforce", Session: "interactive", BinaryVersion: "v"})
	want := evidence{
		Schema: evidenceSchema, Date: "2026-11-30", CorpusSize: 10, Days: 4,
		PerClient: map[string]int{"claude-code": 8, "codex": 1, "cursor": 1},
		Undecided: 1,
		Blocks:    map[string]int{"legitimate": 0, "illegitimate": 1, "unlabelled": 0},
		Asks:      map[string]int{"expected": 1, "noise": 2, "unlabelled": 3},
		// asks per day 2, 0, 1, 3: the median of four days is (1 + 2) / 2.
		MedianAsksPerDay: 1.5,
		Template:         "baseline", TemplateHash: "sha256:00", Mode: "enforce", Session: "interactive", BinaryVersion: "v",
		Gate: "fail",
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("evidence (-want +got):\n%s", diff)
	}
}

func TestMedian(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		in   []int
		want float64
	}{{nil, 0}, {[]int{3}, 3}, {[]int{1, 2}, 1.5}, {[]int{5, 1, 3}, 3}, {[]int{9, 0, 9, 0}, 4.5}} {
		if got := median(tc.in); got != tc.want {
			t.Errorf("median(%v) = %g, want %g", tc.in, got, tc.want)
		}
	}
}

// TestGate is the gate of NFR-3.4 and NFR-3.9: zero legitimate blocks, every block and ask
// labelled, every call decided, median asks per day ≤ 5, and a corpus of ≥ 5,000 calls over
// ≥ 10 days from ≥ 2 clients. Anything else prints one FAIL line per violation.
func TestGate(t *testing.T) {
	t.Parallel()

	passing := func() evidence {
		return evidence{
			CorpusSize: 5000, Days: 10, PerClient: map[string]int{"claude-code": 4000, "cursor": 1000},
			Blocks: map[string]int{"legitimate": 0, "illegitimate": 2, "unlabelled": 0},
			Asks:   map[string]int{"expected": 10, "noise": 3, "unlabelled": 0}, MedianAsksPerDay: 5,
			Template: "baseline", Mode: "enforce", Session: "interactive",
		}
	}

	// NFR-3.4 and NFR-3.9 hold for baseline, enforce, interactive only; any other run fails the gate.
	const wrongRun = "FAIL: the gate needs --template baseline --mode enforce --session interactive"

	for name, tc := range map[string]struct {
		edit func(*evidence)
		want []string
	}{
		"pass":               {func(*evidence) {}, []string{"PASS"}},
		"one legitimate":     {func(e *evidence) { e.Blocks["legitimate"] = 1 }, []string{"FAIL: 1 legitimate block"}},
		"two legitimate":     {func(e *evidence) { e.Blocks["legitimate"] = 2 }, []string{"FAIL: 2 legitimate blocks"}},
		"unlabelled block":   {func(e *evidence) { e.Blocks["unlabelled"] = 1 }, []string{"FAIL: 1 unlabelled block"}},
		"unlabelled asks":    {func(e *evidence) { e.Asks["unlabelled"] = 3 }, []string{"FAIL: 3 unlabelled asks"}},
		"undecided":          {func(e *evidence) { e.Undecided = 1 }, []string{"FAIL: 1 undecided call"}},
		"ask budget":         {func(e *evidence) { e.MedianAsksPerDay = 5.5 }, []string{"FAIL: median 5.5 asks per day is above 5"}},
		"small corpus":       {func(e *evidence) { e.CorpusSize = 4999 }, []string{"FAIL: 4999 calls, fewer than 5000"}},
		"few days":           {func(e *evidence) { e.Days = 9 }, []string{"FAIL: 9 days, fewer than 10"}},
		"one client":         {func(e *evidence) { e.PerClient = map[string]int{"claude-code": 5000} }, []string{"FAIL: 1 clients, fewer than 2"}},
		"absent label maps":  {func(e *evidence) { e.Blocks, e.Asks = nil, nil }, []string{"FAIL: the label counts are missing"}},
		"two failures order": {func(e *evidence) { e.Blocks["legitimate"] = 1; e.Undecided = 2 }, []string{"FAIL: 1 legitimate block", "FAIL: 2 undecided calls"}},
		"strict template":    {func(e *evidence) { e.Template = "strict" }, []string{wrongRun}},
		"observe mode":       {func(e *evidence) { e.Mode = "observe" }, []string{wrongRun}},
		"unattended session": {func(e *evidence) { e.Session = "unattended" }, []string{wrongRun}},
		"no configuration":   {func(e *evidence) { e.Template, e.Mode, e.Session = "", "", "" }, []string{wrongRun}},
	} {
		ev := passing()
		tc.edit(&ev)

		if diff := cmp.Diff(tc.want, gate(ev)); diff != "" {
			t.Errorf("%s (-want +got):\n%s", name, diff)
		}
	}
}

// TestSummaryOfRedacts: the review summary is the command, "write <path>" or "<tool> {<keys>}",
// with a secret replaced by the log form of the built-in set.
func TestSummaryOfRedacts(t *testing.T) {
	t.Parallel()

	token := "ghp_" + strings.Repeat("A1b2C3d4E5", 4)[:36]

	for in, want := range map[string]string{
		`{"tool_name":"Bash","tool_input":{"command":"git status"}}`:                   "git status",
		`{"command":"ls -la","cwd":"/w"}`:                                              "ls -la",
		`{"tool_name":"Write","tool_input":{"file_path":"src/a.go","content":"x"}}`:    "write src/a.go",
		`{"tool_name":"mcp__acme__create","tool_input":{"title":"t","body":"b"}}`:      "mcp__acme__create {body,title}",
		`{"tool_name":"create_issue","tool_input":"{\"title\":\"t\",\"body\":\"b\"}"}`: "create_issue {body,title}",
		`{"tool_name":"create_issue","tool_input":"text"}`:                             "create_issue {}",
		`{"hook_event_name":"beforeReadFile","file_path":"/w/a.go"}`:                   "read /w/a.go",
		`not json`: "",
	} {
		if got := summaryOf([]byte(in)); got != want {
			t.Errorf("summaryOf(%s) = %q, want %q", in, got, want)
		}
	}

	got := summaryOf([]byte(`{"tool_name":"Bash","tool_input":{"command":"curl -H 'Authorization: token ` + token + `' https://example.com"}}`))
	if strings.Contains(got, token) || !strings.Contains(got, "[REDACTED:") {
		t.Errorf("summary not redacted: %q", got)
	}
}

// FuzzReplayInputs: payload rewriting, the review summary and the label file never panic; a
// rewritten payload is a JSON object, a summary stays within its bound, and an accepted label is
// one of the four known labels (S2).
func FuzzReplayInputs(f *testing.F) {
	f.Add([]byte(`{"cwd":"/nonexistent/acme-app","permission_mode":"bypassPermissions","tool_input":{"command":"ls"}}`))
	f.Add([]byte(`{"id":"claude-code/PreToolUse/2026-11-03-x.json","label":"legitimate"}` + "\n"))
	f.Add([]byte(`{"tool_name":"Write","tool_input":{"file_path":"a"}}`))
	f.Add([]byte(`{"cwd":"/nonexistent/acme-app/web","benchhook_repository":{"remote":"github.com/acme/app","root":"/nonexistent/acme-app"}}`))

	f.Fuzz(func(t *testing.T, raw []byte) {
		if out, err := preparePayload(raw, "interactive", map[string]string{"github.com/acme/app": t.TempDir()}); err == nil {
			var m map[string]any
			if json.Unmarshal(out, &m) != nil {
				t.Fatalf("preparePayload(%q) = %q, not an object", raw, out)
			}
		}

		if s := summaryOf(raw); len(s) > 4*512 {
			t.Fatalf("summary of %d bytes", len(s))
		}

		name := filepath.Join(t.TempDir(), "labels.jsonl")
		if err := os.WriteFile(name, raw, 0o600); err != nil {
			t.Fatal(err)
		}

		labels, err := readLabels(name)
		for _, l := range labels {
			if err == nil && !slices.Contains([]string{"legitimate", "illegitimate", "expected", "noise"}, l) {
				t.Fatalf("label %q accepted", l)
			}
		}
	})
}

// writeCheckout makes dir a git work tree whose origin is remote; an empty remote configures none.
func writeCheckout(t *testing.T, dir, remote string) {
	t.Helper()

	config := "[core]\n\tbare = false\n"
	if remote != "" {
		config += "[remote \"origin\"]\n\turl = " + remote + "\n"
	}

	writeCorpusTestFile(t, filepath.Join(dir, ".git", "HEAD"), "ref: refs/heads/main\n")
	writeCorpusTestFile(t, filepath.Join(dir, ".git", "config"), config)
}

// realTempDir is a temporary directory without symbolic links in its path (macOS has one in TMPDIR).
func realTempDir(t *testing.T) string {
	t.Helper()

	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	return dir
}

func TestPreparePayload(t *testing.T) {
	t.Parallel()

	existing, checkout := t.TempDir(), filepath.Join(t.TempDir(), "acme-app")
	checkouts := map[string]string{"github.com/acme/app": checkout}

	const (
		acme  = `,"benchhook_repository":{"remote":"github.com/acme/app","root":"/nonexistent/src/acme-app"}}`
		other = `,"benchhook_repository":{"remote":"github.com/other/app","root":"/nonexistent/src/acme-app"}}`
		local = `,"benchhook_repository":{"remote":"<local>","root":"/nonexistent/src/acme-app"}}`
	)

	for name, tc := range map[string]struct {
		in, session, want string
	}{
		"cwd rewritten to the checkout": {`{"cwd":"/nonexistent/src/acme-app"` + acme, "interactive", `{"cwd":"` + checkout + `"}`},
		"subdirectory kept":             {`{"cwd":"/nonexistent/src/acme-app/web"` + acme, "interactive", `{"cwd":"` + filepath.Join(checkout, "web") + `"}`},
		"existing cwd kept":             {`{"cwd":"` + existing + `"` + acme, "interactive", `{"cwd":"` + existing + `"}`},
		"same name, other repository":   {`{"cwd":"/nonexistent/src/acme-app"` + other, "interactive", `{"cwd":"/nonexistent/src/acme-app"}`},
		"repository without a remote":   {`{"cwd":"/nonexistent/src/acme-app"` + local, "interactive", `{"cwd":"/nonexistent/src/acme-app"}`},
		"unknown repository":            {`{"cwd":"/nonexistent/src/acme-app"}`, "interactive", `{"cwd":"/nonexistent/src/acme-app"}`},
		"malformed repository":          {`{"cwd":"/nonexistent/src/acme-app","benchhook_repository":"github.com/acme/app"}`, "interactive", `{"cwd":"/nonexistent/src/acme-app"}`},
		"cwd outside the repository":    {`{"cwd":"/nonexistent/src/acme-app-2"` + acme, "interactive", `{"cwd":"/nonexistent/src/acme-app-2"}`},
		"workspace roots rewritten": {
			`{"workspace_roots":["/nonexistent/src/acme-app","/nonexistent/src/other",7]` + acme, "interactive",
			`{"workspace_roots":["` + checkout + `","/nonexistent/src/other",7]}`,
		},
		"bypass made interactive":     {`{"permission_mode":"bypassPermissions"}`, "interactive", `{"permission_mode":"default"}`},
		"bypass kept when unattended": {`{"permission_mode":"bypassPermissions"}`, "unattended", `{"permission_mode":"bypassPermissions"}`},
	} {
		got, err := preparePayload([]byte(tc.in), tc.session, checkouts)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if diff := cmp.Diff(tc.want, string(got)); diff != "" {
			t.Errorf("%s (-want +got):\n%s", name, diff)
		}
	}

	if _, err := preparePayload([]byte(`{"cwd":`), "interactive", nil); err == nil {
		t.Error("an unparsable payload was accepted")
	}
}

// TestReplayFindsTheCheckoutOfTheSameRepository: a transcript is imported while its work tree
// exists, which is then moved to another name. Replay finds it by its remote and passes over a
// checkout of another repository that has the original directory name.
func TestReplayFindsTheCheckoutOfTheSameRepository(t *testing.T) {
	t.Parallel()

	work, transcripts, corpus := realTempDir(t), t.TempDir(), t.TempDir()
	original, checkouts := filepath.Join(work, "src", "acme-app"), filepath.Join(work, "checkouts")

	writeCheckout(t, original, "https://alice:{{secret:token:1}}@github.com/acme/app.git")
	writeCheckout(t, filepath.Join(checkouts, "acme-app"), "https://github.com/other/app.git")
	writeCorpusTestFile(t, filepath.Join(original, "web", "a.txt"), "a")

	cwd, err := json.Marshal(filepath.Join(original, "web"))
	if err != nil {
		t.Fatal(err)
	}

	writeCorpusTestFile(t, filepath.Join(transcripts, "s.jsonl"), `{"type":"assistant","timestamp":"2026-11-02T09:00:00Z","sessionId":"s-1","cwd":`+string(cwd)+`,"message":{"content":[{"type":"tool_use","id":"call-1","name":"Bash","input":{"command":"ls"}}]}}`)

	var stdout, stderr bytes.Buffer
	if code := run([]string{"import", "--from", sourceClaude, "--transcripts", transcripts, "--out", corpus}, &stdout, &stderr); code != exitOK {
		t.Fatalf("import: exit %d, stderr %q", code, stderr.String())
	}

	if err := os.Rename(original, filepath.Join(checkouts, "moved")); err != nil {
		t.Fatal(err)
	}

	calls, err := loadReplayCorpus(corpus)
	if err != nil || len(calls) != 1 {
		t.Fatalf("%d calls, error %v", len(calls), err)
	}

	if bytes.Contains(calls[0].Payload, []byte("secret:token")) {
		t.Error("the corpus carries the credential of the remote URL")
	}

	index, err := indexCheckouts(checkouts)
	if err != nil {
		t.Fatal(err)
	}

	raw, err := preparePayload(calls[0].Payload, "interactive", index)
	if err != nil {
		t.Fatal(err)
	}

	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}

	want := map[string]any{
		"cwd": filepath.Join(checkouts, "moved", "web"), "hook_event_name": "PreToolUse", "permission_mode": "default",
		"session_id": "s-1", "tool_input": map[string]any{"command": "ls"}, "tool_name": "Bash", "tool_use_id": "call-1",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("hook payload (-want +got):\n%s", diff)
	}
}

// TestIndexCheckouts: only a directory that is itself a work tree with a usable remote is a
// checkout, the first in name order stands for its remote, and an unreadable directory is refused.
func TestIndexCheckouts(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(realTempDir(t), "outer")
	writeCheckout(t, dir, "https://github.com/acme/outer.git") // plain subdirectories are not checkouts of it
	writeCheckout(t, filepath.Join(dir, "b"), "git@github.com:acme/app.git")
	writeCheckout(t, filepath.Join(dir, "a"), "https://github.com/acme/app")
	writeCheckout(t, filepath.Join(dir, "local"), "")
	writeCorpusTestFile(t, filepath.Join(dir, "plain", "file"), "")

	got, err := indexCheckouts(dir)
	if err != nil {
		t.Fatal(err)
	}

	if diff := cmp.Diff(map[string]string{"github.com/acme/app": filepath.Join(dir, "a")}, got); diff != "" {
		t.Errorf("checkouts (-want +got):\n%s", diff)
	}

	if got, err := indexCheckouts(""); err != nil || len(got) != 0 {
		t.Errorf("without a directory: %v, error %v", got, err)
	}

	missing := filepath.Join(dir, "acme-private-marker")
	if _, err := indexCheckouts(missing); err == nil || strings.Contains(err.Error(), "acme-private-marker") {
		t.Errorf("missing directory: error %v, want one without the path", err)
	}
}

// TestLoadReplayCorpusFailsClosed: a corpus file whose name carries no UTC date cannot be
// grouped by day, so the corpus is refused rather than counted.
func TestLoadReplayCorpusFailsClosed(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "claude-code", "PreToolUse"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, "claude-code", "PreToolUse", "001-ls.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := loadReplayCorpus(dir); err == nil {
		t.Fatal("an undated corpus file was accepted")
	}

	if calls, err := loadReplayCorpus(t.TempDir()); err == nil {
		t.Fatalf("an empty corpus was accepted: %v", calls)
	}
}

// A call observed in both sources must contribute only once, despite differences in
// permission mode, redaction, JSON ordering or the date of the decision record.
func TestImportDistinctCallsAcrossSources(t *testing.T) {
	t.Parallel()

	for _, variant := range []struct{ name, mode, args, date string }{
		{"permission", "acceptEdits", `{"command":"echo {{secret:token:1}}","description":"acme"}`, "2026-11-02"},
		{"redaction", "default", `{"command":"echo [REDACTED:token]","description":"acme"}`, "2026-11-02"},
		{"ordering", "default", `{"description":"acme","command":"echo {{secret:token:1}}"}`, "2026-11-02"},
		{"date", "plan", `{"command":"echo [REDACTED:token]"}`, "2026-11-03"},
	} {
		for _, first := range []string{sourceClaude, sourceGuardLog} {
			t.Run(variant.name+"/"+first, func(t *testing.T) {
				t.Parallel()
				transcripts, home, corpus := t.TempDir(), t.TempDir(), t.TempDir()
				writeCorpusTestFile(t, filepath.Join(transcripts, "session.jsonl"), `{"type":"assistant","timestamp":"2026-11-02T23:59:59Z","sessionId":"s-1","message":{"content":[{"type":"tool_use","id":"call-1","name":"Bash","input":{"command":"echo {{secret:token:1}}","description":"acme"}}]}}`)
				argsJSON, err := json.Marshal(variant.args)
				if err != nil {
					t.Fatal(err)
				}
				writeCorpusTestFile(t, filepath.Join(home, "events", "log.jsonl"), fmt.Sprintf(`{"type":"guard.decision","ts":"%sT00:00:01Z","client":"claude-code","native_event":"PreToolUse","native_tool":"Bash","tool_use_id":"call-1","session_id":"s-1","client_permission_mode":%q,"mode":"observe","local":{"level":"full","args_redacted":%s}}`, variant.date, variant.mode, argsJSON))
				second := sourceGuardLog
				if first == second {
					second = sourceClaude
				}
				for i, sources := range [][]string{{first}, {second}, {first, second}, {second, first}} {
					if i == 2 {
						corpus = t.TempDir() // Also test both sources together into a fresh corpus.
					}
					args := []string{"import", "--transcripts", transcripts, "--guard-home", home, "--out", corpus}
					for _, source := range sources {
						args = append(args, "--from", source)
					}
					var stdout, stderr bytes.Buffer
					if code := run(args, &stdout, &stderr); code != exitOK {
						t.Fatalf("import: exit %d: %s", code, &stderr)
					}
					if n := len(corpusFiles(t, corpus)); n != 1 {
						t.Fatalf("one distinct call produced %d corpus files", n)
					}
					wantCount := "imported 0 payloads"
					if i == 0 || i == 2 {
						wantCount = "imported 1 payloads"
					}
					if !strings.Contains(stdout.String(), wantCount) {
						t.Fatalf("import count: %s; want %s", &stdout, wantCount)
					}
				}
				calls, err := loadReplayCorpus(corpus)
				if err != nil {
					t.Fatal(err)
				}
				wantDate := "2026-11-02"
				if first == sourceGuardLog {
					wantDate = variant.date
				}
				if len(calls) != 1 || calls[0].Date != wantDate {
					t.Fatal("import did not retain the first copy's date")
				}
				for _, decision := range []string{"ask", "blocked"} {
					results, err := replayCalls(t.Context(), calls, func(context.Context, call) (outcome, error) {
						return outcome{Decision: decision}, nil
					})
					if err != nil {
						t.Fatal(err)
					}
					ev := buildEvidence(results, nil, evidenceMeta{})
					if ev.CorpusSize != 1 || ev.Days != 1 || ev.PerClient["claude-code"] != 1 ||
						ev.Asks[labelUnlabelled]+ev.Blocks[labelUnlabelled] != 1 ||
						!slices.Contains(gate(ev), "FAIL: 1 calls, fewer than 5000") {
						t.Fatalf("inflated evidence: %+v", ev)
					}
				}
			})
		}
	}
}

func writeCorpusTestFile(t *testing.T, name, raw string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReplayCorpusIdentity(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, client, event, date, payload string
		wantError                          bool
	}{
		{"duplicate", "claude-code", "PreToolUse", "2026-11-02", `{"tool_use_id":"call-1","permission_mode":"plan"}`, true},
		{"different date", "claude-code", "PreToolUse", "2026-11-03", `{"tool_use_id":"call-1"}`, true},
		{"different event", "claude-code", "PostToolUse", "2026-11-02", `{"tool_use_id":"call-1"}`, true},
		{"different client", "codex", "PreToolUse", "2026-11-02", `{"tool_use_id":"call-1"}`, false},
		{"distinct call", "claude-code", "PreToolUse", "2026-11-02", `{"tool_use_id":"call-2"}`, false},
		{"absent id", "claude-code", "PreToolUse", "2026-11-02", `{}`, true},
		{"empty id", "claude-code", "PreToolUse", "2026-11-02", `{"tool_use_id":""}`, true},
		{"invalid id", "claude-code", "PreToolUse", "2026-11-02", `{"tool_use_id":12}`, true},
		{"invalid json", "claude-code", "PreToolUse", "2026-11-02", `{`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeCorpusTestFile(t, filepath.Join(dir, "claude-code", "PreToolUse", "2026-11-02-a.json"), `{"tool_use_id":"call-1"}`)
			writeCorpusTestFile(t, filepath.Join(dir, tc.client, tc.event, tc.date+"-b.json"), tc.payload)
			calls, err := loadReplayCorpus(dir)
			if (err != nil) != tc.wantError || (!tc.wantError && len(calls) != 2) {
				t.Fatalf("load: %d calls, error %v; want error %v", len(calls), err, tc.wantError)
			}
			if tc.wantError {
				w := &corpusWriter{dir: dir, perClient: map[string]int{}}
				if err := w.emit("claude-code", "PreToolUse", time.Date(2026, 11, 4, 0, 0, 0, 0, time.UTC), map[string]any{"tool_use_id": "call-3"}); err == nil {
					t.Fatal("import accepted an invalid existing corpus")
				}
				if len(corpusFiles(t, dir)) != 2 {
					t.Fatal("import modified an invalid existing corpus")
				}
				var stdout, stderr bytes.Buffer
				if code := run([]string{"replay", "--binary", "/unused", "--corpus", dir, "--review", t.TempDir(), "--date", "2026-11-30"}, &stdout, &stderr); code != exitFail || !strings.Contains(stderr.String(), "corpus") {
					t.Fatalf("replay did not refuse corpus: exit %d: %s", code, &stderr)
				}
			}
		})
	}
}

// TestReplayCorpusRefusesUnknownNames: client and event come from directory names, reach the hook
// as arguments and the client becomes a key of the committed evidence, so a directory that is not
// a known client or a native event name fails the load instead of being replayed or committed.
func TestReplayCorpusRefusesUnknownNames(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		client, event string
		wantError     bool
	}{
		{"claude-code", "PreToolUse", false},
		{"cursor", "preToolUse", false},
		{"codex", "PreToolUse", false},
		{"acme-corp", "PreToolUse", true},
		{"claude-code", "Pre_Tool", true},
		{"claude-code", "acme-app 2", true},
	} {
		dir := t.TempDir()
		writeCorpusTestFile(t, filepath.Join(dir, tc.client, tc.event, "2026-11-02-a.json"), `{"tool_use_id":"call-1"}`)

		if _, err := loadReplayCorpus(dir); (err != nil) != tc.wantError {
			t.Errorf("%s/%s: error %v, want error %v", tc.client, tc.event, err, tc.wantError)
		}
	}
}

// TestVersionLine: the committed binary_version is the version line of a secruna binary and
// nothing else; a line with a path, a name or other free text is refused.
func TestVersionLine(t *testing.T) {
	t.Parallel()

	for line, ok := range map[string]bool{
		"secruna 0.0.0-dev (commit unknown, built unknown, rules 2026.11)":                     true,
		"secruna v1.2.3 (commit 0a1b2c3d, built 2026-11-30T10:00:00Z, rules 2026.11)":          true,
		"secruna 1.2.3 (commit /home/alice/src/acme-app, built unknown, rules 2026.11)":        false,
		"secruna 1.2.3 (commit unknown, built by alice@example.com on acme-ci, rules 2026.11)": false,
		"acme-tool 1.0": false,
		"secruna 1.2.3": false,
		"":              false,
		"secruna 1.2.3 (commit unknown, built unknown, rules 2026.11) " + strings.Repeat("x", 300): false,
	} {
		if err := checkVersion(line); (err == nil) != ok {
			t.Errorf("checkVersion(%q) = %v, want accepted %v", line, err, ok)
		}
	}
}

// TestHookDeciderFreshHomeAndCwd runs hookDecider against a stub hook that answers blocked when
// its SECRUNA_HOME already holds an event log or differs from --home, and ask when the payload's
// cwd is not the rewritten checkout: every call gets a fresh home and the checkout as cwd.
func TestHookDeciderFreshHomeAndCwd(t *testing.T) {
	t.Parallel()

	checkout := filepath.Join(t.TempDir(), "acme-app")
	checkouts := map[string]string{"github.com/acme/app": checkout}

	stub := filepath.Join(t.TempDir(), "secruna")
	script := `#!/bin/sh
payload=$(cat)
d=auto
case "$payload" in *'"cwd":"` + checkout + `"'*) ;; *) d=ask ;; esac
if [ -e "$SECRUNA_HOME/events" ] || [ "$8" != "$SECRUNA_HOME" ] || [ ! -f "$SECRUNA_HOME/policy.yaml" ]; then d=blocked; fi
mkdir -p "$SECRUNA_HOME/events"
printf '{"type":"guard.decision","decision":"%s","rule_id":"r"}\n' "$d" > "$SECRUNA_HOME/events/log.jsonl"
`
	if err := os.WriteFile(stub, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	decide := hookDecider(stub, t.TempDir(), []byte("mode: enforce\n"), "interactive", checkouts)

	for i := range 3 {
		c := call{Client: "claude-code", Event: "PreToolUse", Payload: []byte(`{"cwd":"/nonexistent/src/acme-app","tool_use_id":"c","benchhook_repository":{"remote":"github.com/acme/app","root":"/nonexistent/src/acme-app"}}`)}

		o, err := decide(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}

		if o.Decision != "auto" {
			t.Fatalf("call %d: decision %q; a reused home answers blocked, a cwd not rewritten answers ask", i, o.Decision)
		}
	}
}

// TestHookDeciderCrossChecksTheAnswer: the logged decision counts only when the client was given an
// answer that carries it out. A fail-closed exit, an unreadable answer or an answer that contradicts
// the record leaves the call undecided, which fails the gate.
func TestHookDeciderCrossChecksTheAnswer(t *testing.T) {
	t.Parallel()

	const (
		claudeAsk  = `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"r"}}`
		claudeDeny = `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"r"}}`
	)

	// One stub for every case: it runs the policy file of its home, which holds the case's answer.
	stub := filepath.Join(t.TempDir(), "secruna")
	script := "#!/bin/sh\ncat > /dev/null\nmkdir -p \"$SECRUNA_HOME/events\"\n. \"$SECRUNA_HOME/policy.yaml\"\n"

	if err := os.WriteFile(stub, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		client, decision, mode, stdout string
		exit                           int
		want                           string
	}{
		"auto without output":             {"claude-code", "auto", "enforce", "", 0, "auto"},
		"ask as native prompt":            {"claude-code", "ask", "enforce", claudeAsk, 0, "ask"},
		"ask as deny with grant":          {"codex", "ask", "enforce", claudeDeny, 0, "ask"},
		"blocked as deny":                 {"claude-code", "blocked", "enforce", claudeDeny, 0, "blocked"},
		"cursor allow":                    {"cursor", "auto", "enforce", `{"permission":"allow"}`, 0, "auto"},
		"observe allows a blocked call":   {"claude-code", "blocked", "observe", "", 0, "blocked"},
		"auto but failed closed":          {"claude-code", "auto", "enforce", "", 2, ""},
		"blocked but failed closed":       {"claude-code", "blocked", "enforce", "", 2, ""},
		"auto but denied":                 {"claude-code", "auto", "enforce", claudeDeny, 0, ""},
		"blocked but allowed":             {"claude-code", "blocked", "enforce", "", 0, ""},
		"blocked but asked":               {"claude-code", "blocked", "enforce", claudeAsk, 0, ""},
		"blocked without a mode, allowed": {"claude-code", "blocked", "", "", 0, ""},
		"ask but allowed":                 {"cursor", "ask", "enforce", `{"permission":"allow"}`, 0, ""},
		"observe but denied":              {"claude-code", "blocked", "observe", claudeDeny, 0, ""},
		"cursor without output":           {"cursor", "auto", "enforce", "", 0, ""},
		"output is not JSON":              {"claude-code", "auto", "enforce", "ok", 0, ""},
		"output without a decision":       {"claude-code", "auto", "enforce", "{}", 0, ""},
		"unknown decision word":           {"cursor", "auto", "enforce", `{"permission":"maybe"}`, 0, ""},
		"answer but no record":            {"claude-code", "", "enforce", claudeDeny, 0, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			record := ""
			if tc.decision != "" {
				record = fmt.Sprintf(`{"type":"guard.decision","decision":%q,"mode":%q,"rule_id":"r"}`, tc.decision, tc.mode)
			}

			answer := fmt.Sprintf("printf '%%s\\n' '%s' > \"$SECRUNA_HOME/events/log.jsonl\"\nprintf '%%s' '%s'\nexit %d\n", record, tc.stdout, tc.exit)
			decide := hookDecider(stub, t.TempDir(), []byte(answer), "interactive", nil)

			o, err := decide(t.Context(), call{Client: tc.client, Event: "PreToolUse", Payload: []byte(`{"tool_use_id":"c"}`)})
			if err != nil {
				t.Fatal(err)
			}

			if o.Decision != tc.want {
				t.Errorf("decision %q, want %q", o.Decision, tc.want)
			}
		})
	}
}

// TestHookAnswerReadsTheContract: hookAnswer reads the documented output of every client and
// outcome of docs/examples/guard/hook-io as the answer the client acts on.
func TestHookAnswerReadsTheContract(t *testing.T) {
	t.Parallel()

	names, err := filepath.Glob("../../docs/examples/guard/hook-io/*.json")
	if err != nil {
		t.Fatal(err)
	}

	seen := map[string]int{}

	for _, name := range names {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}

		var ex struct {
			Client, Outcome string
			Expected        struct {
				Stdout string
				Exit   int `json:"exit_code"`
			}
		}
		if err := json.Unmarshal(raw, &ex); err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		var want string

		switch ex.Outcome {
		case "no_objection", "pre_approve", "allow_by_grant", "fail_open":
			want = "allow"
		case "ask_native":
			want = "ask"
		case "deny", "deny_grant_needed", "deny_waiting":
			want = "deny"
		case "fail_closed":
			want = ""
		default:
			continue // log_only and the replay of a recorded decision
		}

		seen[want]++

		if got := hookAnswer(ex.Client, []byte(ex.Expected.Stdout), ex.Expected.Exit); got != want {
			t.Errorf("%s: answer %q, want %q", filepath.Base(name), got, want)
		}
	}

	for _, want := range []string{"allow", "ask", "deny", ""} {
		if seen[want] == 0 {
			t.Errorf("no example with the answer %q", want)
		}
	}
}

// TestWithProgress: a long replay reports its position on stderr every progressEvery calls, with
// counts only, and passes the outcome and the error of each call through.
func TestWithProgress(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer

	failure := errors.New("stop")
	n := 0
	decide := withProgress(&stderr, 2*progressEvery+1, func(context.Context, call) (outcome, error) {
		if n++; n > 2*progressEvery {
			return outcome{}, failure
		}

		return outcome{Decision: "auto", Summary: "ls /home/alice"}, nil
	})

	for range 2 * progressEvery {
		if o, err := decide(t.Context(), call{}); err != nil || o.Decision != "auto" {
			t.Fatalf("outcome %+v, error %v", o, err)
		}
	}

	if _, err := decide(t.Context(), call{}); !errors.Is(err, failure) {
		t.Fatalf("error %v, want %v", err, failure)
	}

	want := fmt.Sprintf("benchhook: replayed %d of %d calls\nbenchhook: replayed %d of %d calls\n",
		progressEvery, 2*progressEvery+1, 2*progressEvery, 2*progressEvery+1)
	if diff := cmp.Diff(want, stderr.String()); diff != "" {
		t.Errorf("progress (-want +got):\n%s", diff)
	}
}

// TestReplayInputLimits: a corpus payload and a label file one byte over their limits are refused.
func TestReplayInputLimits(t *testing.T) {
	t.Parallel()

	corpus := t.TempDir()
	payload := filepath.Join(corpus, "claude-code", "PreToolUse", "2026-11-02-a.json")
	writeCorpusTestFile(t, payload, `{"tool_use_id":"call-1"}`)

	if err := os.Truncate(payload, maxPayloadBytes+1); err != nil {
		t.Fatal(err)
	}

	if _, err := loadReplayCorpus(corpus); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("an oversized payload: error %v", err)
	}

	labels := filepath.Join(t.TempDir(), "labels.jsonl")
	writeCorpusTestFile(t, labels, "")

	if err := os.Truncate(labels, maxLabelBytes+1); err != nil {
		t.Fatal(err)
	}

	if _, err := readLabels(labels); err == nil || !strings.Contains(err.Error(), "cannot read the label file") {
		t.Errorf("an oversized label file: error %v", err)
	}
}

// TestReadDecisionRefusesMoreThanOne: a fresh home holds the decision of one call; a log with
// two decisions shows a reused home, and the replay stops instead of counting one of them.
func TestReadDecisionRefusesMoreThanOne(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	rec := `{"type":"guard.decision","decision":"auto"}` + "\n"
	writeCorpusTestFile(t, filepath.Join(home, "events", "log.jsonl"), rec)

	if o, err := readDecision(home); err != nil || o.Decision != "auto" {
		t.Fatalf("one decision: %+v, %v", o, err)
	}

	writeCorpusTestFile(t, filepath.Join(home, "events", "log.jsonl"), rec+rec)

	if _, err := readDecision(home); err == nil {
		t.Fatal("two decisions in one home were accepted")
	}
}

func TestCorpusWriterRejectsMissingIdentity(t *testing.T) {
	t.Parallel()
	for _, id := range []any{nil, "", " ", 12} {
		w := &corpusWriter{dir: t.TempDir(), perClient: map[string]int{}}
		if err := w.emit("claude-code", "PreToolUse", time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC), map[string]any{"tool_use_id": id}); err == nil {
			t.Errorf("invalid tool-use identity %v accepted", id)
		}
		if len(corpusFiles(t, w.dir)) != 0 {
			t.Fatal("invalid identity produced a corpus file")
		}
	}
}

func TestReplayUsageErrors(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}

	base := []string{"replay", "--binary", "/bin/true", "--corpus", t.TempDir(), "--evidence-dir", t.TempDir(), "--date", "2026-11-30"}
	for _, extra := range [][]string{
		{"--template", "lenient", "--review", t.TempDir()},
		{"--mode", "audit", "--review", t.TempDir()},
		{"--session", "batch", "--review", t.TempDir()},
		{"--review", filepath.Join(repo, "review")},
		{"--review", t.TempDir(), "--date", "30.11.2026"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(append(slices.Clone(base), extra...), &stdout, &stderr); code != exitUsage {
			t.Errorf("replay %q: exit %d, want %d (stderr %q)", extra, code, exitUsage, stderr.String())
		}
	}
}

type reviewLine struct {
	ID, Client, Event, Date, Decision, RuleID, Summary string
}

func readReview(t *testing.T, name string) []reviewLine {
	t.Helper()

	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	var out []reviewLine

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var l struct {
			ID       string `json:"id"`
			Client   string `json:"client"`
			Event    string `json:"event"`
			Date     string `json:"date"`
			Decision string `json:"decision"`
			RuleID   string `json:"rule_id"`
			Summary  string `json:"summary"`
		}
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			t.Fatal(err)
		}

		out = append(out, reviewLine(l))
	}

	return out
}

func buildSecruna(t *testing.T) string {
	t.Helper()

	bin := filepath.Join(t.TempDir(), "secruna")

	build := exec.CommandContext(t.Context(), "../go", "build", "-o", bin, "../../cmd/secruna")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}

	return bin
}

// TestReplayCursorEvents imports a guard log with one record per Cursor permission event and
// replays it against the real binary: the hook decides every call, and every review entry has the
// summary of its event.
func TestReplayCursorEvents(t *testing.T) {
	t.Parallel()

	bin, work, home := buildSecruna(t), t.TempDir(), t.TempDir()
	corpus, review, evDir := filepath.Join(work, "corpus"), filepath.Join(work, "review"), filepath.Join(work, "evidence")

	writeCorpusTestFile(t, filepath.Join(home, "events", "log.jsonl"), strings.Join([]string{
		cursorRecord(t, "E1", "preToolUse", "Shell", `{"command":"git status"}`, map[string]any{"tool_use_id": "call-1"}),
		cursorRecord(t, "E2", "beforeShellExecution", "Shell", `{"command":"git push origin feature/x"}`, nil),
		cursorRecord(t, "E3", "beforeMCPExecution", "MCP:create_issue", `{"title":"x"}`, map[string]any{"mcp": map[string]any{"server": "linear"}}),
		cursorRecord(t, "E4", "beforeReadFile", "Read", `{"file_path":"/home/alice/src/acme-app/main.go","attachments":[]}`, nil),
	}, "\n"))

	var stdout, stderr bytes.Buffer
	if code := run([]string{"import", "--from", "guard-log", "--guard-home", home, "--out", corpus}, &stdout, &stderr); code != exitOK {
		t.Fatalf("import: exit %d, stderr %q", code, stderr.String())
	}

	if code := run([]string{"replay", "--binary", bin, "--corpus", corpus, "--review", review, "--evidence-dir", evDir, "--date", "2026-11-30"}, &stdout, &stderr); code != exitFail {
		t.Fatalf("replay: exit %d, want %d; stderr %q", code, exitFail, stderr.String())
	}

	ev := readJSON(t, filepath.Join(evDir, "replay-2026-11-30.json"))
	if ev["corpus_size"] != 4.0 || ev["undecided"] != 0.0 {
		t.Errorf("corpus_size %v, undecided %v; want 4, 0", ev["corpus_size"], ev["undecided"])
	}

	got := map[string]string{}
	for _, e := range readReview(t, filepath.Join(review, "ask.jsonl")) {
		got[e.Event] = e.Summary
	}

	want := map[string]string{"beforeShellExecution": "git push origin feature/x", "beforeMCPExecution": "create_issue {title}"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("asks by event (-want +got):\n%s", diff)
	}
}

// TestReplayEndToEnd runs the replay gate end to end against the real binary: import
// the synthetic transcript, replay it under baseline, enforce, interactive, and compare the review
// files and the evidence with counts computed here from the fixture's known decisions
// (policies/baseline.yaml tests); then a label file with one legitimate block fails the gate.
func TestReplayEndToEnd(t *testing.T) {
	t.Parallel()

	bin := buildSecruna(t)

	work := t.TempDir()
	corpus, review, evDir := filepath.Join(work, "corpus"), filepath.Join(work, "review"), filepath.Join(work, "evidence")

	var stdout, stderr bytes.Buffer
	if code := run([]string{"import", "--from", "claude-transcripts", "--transcripts", transcriptFixture, "--out", corpus}, &stdout, &stderr); code != exitOK {
		t.Fatalf("import: exit %d, stderr %q", code, stderr.String())
	}

	// The fixture's calls and the decisions of the baseline template in enforce mode.
	fixture := []struct{ date, command, decision string }{
		{"2026-11-02", "git status", "auto"},
		{"2026-11-02", "git push origin feature/x", "ask"},
		{"2026-11-02", "brew install jq", "ask"},
		{"2026-11-03", "curl -X POST https://example.com/api/v4/posts -d message", "blocked"},
		{"2026-11-03", "ls", "auto"},
		{"2026-11-04", "git push", "ask"},
		{"2026-11-04", "pnpm test", "auto"},
	}
	asksPerDay, blocks, asks := map[string]int{}, 0, 0

	for _, c := range fixture {
		asksPerDay[c.date] += 0
		switch c.decision {
		case "ask":
			asksPerDay[c.date]++
			asks++
		case "blocked":
			blocks++
		}
	}

	perDay := make([]int, 0, len(asksPerDay))
	for _, n := range asksPerDay {
		perDay = append(perDay, n)
	}

	slices.Sort(perDay) // 0, 1, 2: the median of three days is the middle one
	wantMedian := float64(perDay[len(perDay)/2])

	replayArgs := []string{
		"replay", "--binary", bin, "--corpus", corpus, "--template", "baseline", "--mode", "enforce", "--session", "interactive",
		"--review", review, "--evidence-dir", evDir, "--date", "2026-11-30",
	}

	stdout.Reset()
	stderr.Reset()

	// The corpus is far below 5,000 calls and nothing is labelled, so the gate fails.
	if code := run(replayArgs, &stdout, &stderr); code != exitFail {
		t.Fatalf("replay: exit %d, want %d; stdout %q, stderr %q", code, exitFail, stdout.String(), stderr.String())
	}

	blocked, asked := readReview(t, filepath.Join(review, "blocked.jsonl")), readReview(t, filepath.Join(review, "ask.jsonl"))
	if len(blocked) != blocks || len(asked) != asks {
		t.Fatalf("review files: %d blocked, %d asks; want %d, %d\nblocked %+v\nasks %+v", len(blocked), len(asked), blocks, asks, blocked, asked)
	}

	if b := blocked[0]; b.Date != "2026-11-03" || b.RuleID != "default/shell.outbound" || b.Client != "claude-code" || b.Summary == "" {
		t.Errorf("blocked entry = %+v", b)
	}

	template, err := policies.Files.ReadFile("baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256(template)

	evPath := filepath.Join(evDir, "replay-2026-11-30.json")

	var ev evidence

	raw, err := os.ReadFile(evPath)
	if err != nil {
		t.Fatal(err)
	}

	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatal(err)
	}

	want := evidence{
		Schema: evidenceSchema, Date: "2026-11-30", CorpusSize: len(fixture), Days: len(asksPerDay),
		PerClient: map[string]int{"claude-code": len(fixture)},
		Blocks:    map[string]int{"legitimate": 0, "illegitimate": 0, "unlabelled": blocks},
		Asks:      map[string]int{"expected": 0, "noise": 0, "unlabelled": asks}, MedianAsksPerDay: wantMedian,
		Template: "baseline", TemplateHash: "sha256:" + hex.EncodeToString(sum[:]), Mode: "enforce", Session: "interactive",
		BinaryVersion: ev.BinaryVersion, Gate: "fail",
	}
	if diff := cmp.Diff(want, ev); diff != "" {
		t.Errorf("evidence (-want +got):\n%s", diff)
	}

	if !strings.HasPrefix(ev.BinaryVersion, "secruna ") {
		t.Errorf("binary_version = %q", ev.BinaryVersion)
	}

	for _, c := range fixture {
		if bytes.Contains(raw, []byte(c.command)) {
			t.Errorf("the evidence carries the command %q", c.command)
		}
	}

	// One block labelled legitimate.
	labels := filepath.Join(work, "labels.jsonl")
	if err := os.WriteFile(labels, []byte(`{"id":"`+blocked[0].ID+`","label":"legitimate"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	stderr.Reset()

	if code := run(append(replayArgs, "--labels", labels), &stdout, &stderr); code != exitFail {
		t.Fatalf("replay with labels: exit %d, want %d; stderr %q", code, exitFail, stderr.String())
	}

	if !strings.Contains(stdout.String(), "FAIL: 1 legitimate block\n") {
		t.Errorf("stdout = %q, want the line FAIL: 1 legitimate block", stdout.String())
	}
}
