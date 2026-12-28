// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/adapters/cursor"
)

const transcriptFixture = "testdata/claude-transcripts"

// TestImportRefusesOutputInsideAWorkTree is the security test of guard-runtime §20.4 item 1:
// the corpus is Content (PRD §6.1), so an --out inside a git work tree (a .git directory, or the
// .git file of a linked work tree) is a usage error and nothing is created.
func TestImportRefusesOutputInsideAWorkTree(t *testing.T) {
	t.Parallel()

	for name, makeGit := range map[string]func(string) error{
		"git directory": func(root string) error { return os.Mkdir(filepath.Join(root, ".git"), 0o700) },
		"git file": func(root string) error {
			return os.WriteFile(filepath.Join(root, ".git"), []byte("gitdir: /x\n"), 0o600)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			if err := makeGit(root); err != nil {
				t.Fatal(err)
			}

			out := filepath.Join(root, "sub", "corpus")

			var stdout, stderr bytes.Buffer

			code := run([]string{"import", "--from", "claude-transcripts", "--transcripts", transcriptFixture, "--out", out}, &stdout, &stderr)
			if code != exitUsage {
				t.Fatalf("exit %d, want %d; stderr %q", code, exitUsage, stderr.String())
			}

			if _, err := os.Stat(filepath.Join(root, "sub")); !os.IsNotExist(err) {
				t.Fatalf("the refused import created %s (err %v)", filepath.Join(root, "sub"), err)
			}

			if stdout.Len() != 0 || !strings.Contains(stderr.String(), "git work tree") {
				t.Fatalf("stdout %q, stderr %q", stdout.String(), stderr.String())
			}
		})
	}

	// This package's own directory is inside the repository's work tree.
	var stdout, stderr bytes.Buffer
	if code := run([]string{"import", "--from", "claude-transcripts", "--transcripts", transcriptFixture, "--out", "corpus-out"}, &stdout, &stderr); code != exitUsage {
		t.Fatalf("relative --out in the repository: exit %d, want %d", code, exitUsage)
	}

	if _, err := os.Stat("corpus-out"); !os.IsNotExist(err) {
		t.Fatal("the refused import created corpus-out in the repository")
	}
}

func TestImportUsageErrors(t *testing.T) {
	t.Parallel()

	out := filepath.Join(t.TempDir(), "corpus")

	for _, args := range [][]string{
		{"import", "--out", out},
		{"import", "--from", "chat-history", "--out", out},
		{"import", "--from", "claude-transcripts", "--out", out, "extra"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != exitUsage {
			t.Errorf("run(%q) = %d, want %d", args, code, exitUsage)
		}
	}
}

// corpusFiles lists <dir>/<client>/<event>/*.json relative to dir.
func corpusFiles(t *testing.T, dir string) []string {
	t.Helper()

	names, err := filepath.Glob(filepath.Join(dir, "*", "*", "*.json"))
	if err != nil {
		t.Fatal(err)
	}

	for i, n := range names {
		rel, err := filepath.Rel(dir, n)
		if err != nil {
			t.Fatal(err)
		}

		names[i] = filepath.ToSlash(rel)
	}

	return names
}

func readJSON(t *testing.T, name string) map[string]any {
	t.Helper()

	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}

	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("%s: %v", name, err)
	}

	return m
}

// TestImportWritesPayloadsFromTranscripts: every tool_use of the synthetic transcript becomes one
// Claude Code PreToolUse payload named by the UTC date of its record; records without a time and
// unparsable lines are skipped and counted; a second import writes the same files.
func TestImportWritesPayloadsFromTranscripts(t *testing.T) {
	t.Parallel()

	out := filepath.Join(t.TempDir(), "corpus")

	var stdout, stderr bytes.Buffer

	args := []string{"import", "--from", "claude-transcripts", "--transcripts", transcriptFixture, "--out", out}
	if code := run(args, &stdout, &stderr); code != exitOK {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}

	if got := stdout.String(); !strings.Contains(got, "imported 7 payloads") || !strings.Contains(got, "skipped 2") || strings.Contains(got, "git") {
		t.Fatalf("stdout = %q", got)
	}

	files := corpusFiles(t, out)
	days := map[string]int{}
	commands := []string{}

	for _, f := range files {
		if !strings.HasPrefix(f, "claude-code/PreToolUse/") {
			t.Fatalf("unexpected file %s", f)
		}

		days[filepath.Base(f)[:10]]++
		p := readJSON(t, filepath.Join(out, f))

		if p["hook_event_name"] != "PreToolUse" || p["tool_name"] != "Bash" || p["session_id"] == "" || p["cwd"] != "/home/alice/src/acme-app" {
			t.Errorf("%s: payload %v", f, p)
		}

		if repo, ok := p["benchhook_repository"]; ok {
			t.Errorf("%s: repository %v recorded for a working directory that does not exist", f, repo)
		}

		in, _ := p["tool_input"].(map[string]any)
		cmdText, _ := in["command"].(string)
		commands = append(commands, cmdText)
	}

	if diff := cmp.Diff(map[string]int{"2026-11-02": 3, "2026-11-03": 2, "2026-11-04": 2}, days); diff != "" {
		t.Errorf("payloads per UTC day (-want +got):\n%s", diff)
	}

	slices.Sort(commands)

	want := []string{"brew install jq", "curl -X POST https://example.com/api/v4/posts -d message", "git push", "git push origin feature/x", "git status", "ls", "pnpm test"}
	if diff := cmp.Diff(want, commands); diff != "" {
		t.Errorf("commands (-want +got):\n%s", diff)
	}

	stdout.Reset()

	if code := run(args, &stdout, &stderr); code != exitOK {
		t.Fatalf("second import: exit %d", code)
	}

	if diff := cmp.Diff(files, corpusFiles(t, out)); diff != "" {
		t.Errorf("a second import changed the corpus (-first +second):\n%s", diff)
	}
}

// TestImportTranscriptPermissionMode: a payload carries the permission mode that the transcript last
// stated before the call, on a user record or a record of its own, and default before any.
func TestImportTranscriptPermissionMode(t *testing.T) {
	t.Parallel()

	toolUse := func(id string) string {
		return `{"type":"assistant","timestamp":"2026-11-02T09:15:00Z","sessionId":"s-1","message":{"content":[{"type":"tool_use","id":"` + id + `","name":"Bash","input":{"command":"ls"}}]}}`
	}

	transcripts, out := t.TempDir(), filepath.Join(t.TempDir(), "corpus")
	writeCorpusTestFile(t, filepath.Join(transcripts, "a.jsonl"), strings.Join([]string{
		toolUse("before"),
		`{"type":"user","permissionMode":"acceptEdits","message":{"content":"go on"}}`,
		toolUse("edits"),
		`{"type":"user","message":{"content":[{"type":"tool_result"}]}}`,
		toolUse("still-edits"),
		`{"type":"permission-mode","permissionMode":"plan","sessionId":"s-1"}`,
		toolUse("plan"),
	}, "\n"))
	writeCorpusTestFile(t, filepath.Join(transcripts, "b.jsonl"), toolUse("other-session"))

	var stdout, stderr bytes.Buffer
	if code := run([]string{"import", "--from", "claude-transcripts", "--transcripts", transcripts, "--out", out}, &stdout, &stderr); code != exitOK {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}

	got := map[string]any{}

	for _, f := range corpusFiles(t, out) {
		p := readJSON(t, filepath.Join(out, f))
		id, _ := p["tool_use_id"].(string)
		got[id] = p["permission_mode"]
	}

	want := map[string]any{"before": "default", "edits": "acceptEdits", "still-edits": "acceptEdits", "plan": "plan", "other-session": "default"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("permission modes (-want +got):\n%s", diff)
	}
}

// TestImportLineLimit: a line over maxImportLine ends its file, counted as skipped; the calls before
// it and the other files are still imported.
func TestImportLineLimit(t *testing.T) {
	t.Parallel()

	line := func(id string) string {
		return `{"type":"assistant","timestamp":"2026-11-02T09:15:00Z","message":{"content":[{"type":"tool_use","id":"` + id + `","name":"Bash","input":{"command":"ls"}}]}}` + "\n"
	}
	logLine := func(id string) string {
		return `{"type":"guard.decision","ts":"2026-11-05T10:00:00Z","client":"codex","native_event":"PreToolUse","native_tool":"Bash","tool_use_id":"` + id + `","mode":"observe","local":{"level":"full","args_redacted":"{}"}}` + "\n"
	}
	bomb := strings.Repeat("x", maxImportLine+1) + "\n"

	in, out := t.TempDir(), t.TempDir()
	writeCorpusTestFile(t, filepath.Join(in, "a.jsonl"), line("t-1")+bomb+line("t-2"))
	writeCorpusTestFile(t, filepath.Join(in, "b.jsonl"), line("t-3"))

	home := t.TempDir()
	writeCorpusTestFile(t, filepath.Join(home, "events", "a.jsonl"), logLine("g-1")+bomb+logLine("g-2"))
	writeCorpusTestFile(t, filepath.Join(home, "events", "b.jsonl"), logLine("g-3"))

	w := &corpusWriter{dir: out, perClient: map[string]int{}}
	if err := importTranscripts(in, w); err != nil {
		t.Fatal(err)
	}

	if err := importGuardLog(home, w); err != nil {
		t.Fatal(err)
	}

	if diff := cmp.Diff(map[string]int{"claude-code": 2, "codex": 2}, w.perClient); diff != "" || w.skipped != 2 {
		t.Errorf("skipped %d, want 2; imported (-want +got):\n%s", w.skipped, diff)
	}
}

// TestImportFileLimit: a source with more files than the limit is refused as such; one at the
// limit is not.
func TestImportFileLimit(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	for _, name := range []string{"a.jsonl", "b.jsonl", "c.jsonl"} {
		writeCorpusTestFile(t, filepath.Join(root, "events", name), "")
	}

	for name, list := range map[string]func(string, int) ([]string, error){"transcripts": transcriptFiles, "guard log": guardLogFiles} {
		if files, err := list(root, 3); err != nil || len(files) != 3 {
			t.Errorf("%s at the limit: %d files, error %v", name, len(files), err)
		}

		if files, err := list(root, 2); !errors.Is(err, errTooManyFiles) || files != nil {
			t.Errorf("%s over the limit: %d files, error %v", name, len(files), err)
		}
	}
}

// TestImportCorpusLimit: a full corpus takes no further payload.
func TestImportCorpusLimit(t *testing.T) {
	t.Parallel()

	w := &corpusWriter{dir: t.TempDir(), perClient: map[string]int{}, seen: map[[2]string]bool{}}
	for i := range maxImported {
		w.seen[[2]string{"codex", strconv.Itoa(i)}] = true
	}

	ts := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	if err := w.emit("claude-code", "PreToolUse", ts, map[string]any{"tool_use_id": "one-more"}); err == nil {
		t.Error("a payload over the corpus limit was accepted")
	}

	if n := len(corpusFiles(t, w.dir)); n != 0 {
		t.Errorf("%d files written over the limit", n)
	}
}

// TestImportGuardLog converts a full-detail guard.decision record of an observe-mode log; records
// without local.args_redacted (standard detail) or with truncated arguments are skipped.
func TestImportGuardLog(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "events"), 0o700); err != nil {
		t.Fatal(err)
	}

	lines := strings.Join([]string{
		`{"type":"guard.decision","ts":"2026-11-05T10:00:00.000Z","client":"claude-code","native_event":"PreToolUse","native_tool":"Bash","tool_use_id":"toolu_9","session_id":"s-1","client_permission_mode":"default","mode":"observe","decision":"auto","repo":{"remote":"github.com/acme/app","root":"."},"local":{"level":"full","args_redacted":"{\"command\":\"git status\"}","paths_abs":{"cwd":"/home/alice/src/acme-app","repo_root":"/home/alice/src/acme-app"}}}`,
		`{"type":"guard.decision","ts":"2026-11-05T10:01:00.000Z","client":"claude-code","native_event":"PreToolUse","native_tool":"Bash","tool_use_id":"toolu_10","session_id":"s-1","decision":"auto","summary":"ls"}`,
		`{"type":"guard.decision","ts":"2026-11-05T10:02:00.000Z","client":"codex","native_event":"PreToolUse","native_tool":"Bash","tool_use_id":"call_1","session_id":"s-2","decision":"auto","local":{"level":"full","args_redacted":"{\"command\":\"echo","args_truncated":true}}`,
		`{"type":"guard.outcome","ts":"2026-11-05T10:03:00.000Z","client":"claude-code","native_event":"PostToolUse","tool_use_id":"toolu_9","outcome":"success"}`,
		// Only observe-mode records at full detail are the corpus: an enforce-mode record and a
		// record whose local part is not at full detail are skipped although they carry arguments.
		`{"type":"guard.decision","ts":"2026-11-05T10:04:00.000Z","client":"claude-code","native_event":"PreToolUse","native_tool":"Bash","tool_use_id":"toolu_11","session_id":"s-1","mode":"enforce","decision":"auto","local":{"level":"full","args_redacted":"{\"command\":\"ls\"}"}}`,
		`{"type":"guard.decision","ts":"2026-11-05T10:05:00.000Z","client":"claude-code","native_event":"PreToolUse","native_tool":"Bash","tool_use_id":"toolu_12","session_id":"s-1","mode":"observe","decision":"auto","local":{"level":"standard","args_redacted":"{\"command\":\"ls\"}"}}`,
		`{"type":"guard.decision","ts":"2026-11-05T10:06:00.000Z","client":"claude-code","native_event":"PreToolUse","native_tool":"Bash","tool_use_id":"toolu_13","session_id":"s-1","decision":"auto","local":{"args_redacted":"{\"command\":\"ls\"}"}}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(home, "events", "2026-11-05.jsonl"), []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(t.TempDir(), "corpus")

	var stdout, stderr bytes.Buffer
	if code := run([]string{"import", "--from", "guard-log", "--guard-home", home, "--out", out}, &stdout, &stderr); code != exitOK {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}

	files := corpusFiles(t, out)
	if len(files) != 1 || !strings.HasPrefix(files[0], "claude-code/PreToolUse/2026-11-05-") {
		t.Fatalf("files = %q", files)
	}

	got := readJSON(t, filepath.Join(out, files[0]))
	want := map[string]any{
		"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_use_id": "toolu_9", "session_id": "s-1",
		"permission_mode": "default", "cwd": "/home/alice/src/acme-app", "tool_input": map[string]any{"command": "git status"},
		"benchhook_repository": map[string]any{"remote": "github.com/acme/app", "root": "/home/alice/src/acme-app"},
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("payload (-want +got):\n%s", diff)
	}

	if !strings.Contains(stdout.String(), "imported 1 payloads") || !strings.Contains(stdout.String(), "skipped 5") {
		t.Errorf("stdout = %q", stdout.String())
	}
}

// cursorRecord is an observe-mode guard.decision record of a Cursor event at full detail; members
// are added to it or replace its own.
func cursorRecord(t *testing.T, id, event, tool, args string, members map[string]any) string {
	t.Helper()

	rec := map[string]any{
		"type": "guard.decision", "id": id, "ts": "2026-11-05T10:00:00.000Z", "client": "cursor", "native_event": event,
		"native_tool": tool, "session_id": "conv-1", "mode": "observe", "decision": "auto",
		"local": map[string]any{"level": "full", "args_redacted": args, "paths_abs": map[string]any{"cwd": "/home/alice/src/acme-app"}},
	}
	maps.Copy(rec, members)

	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}

	return string(raw)
}

// TestImportGuardLogCursorEvents: a record of a Cursor event becomes a payload in the native shape
// of that event, which the Cursor adapter decodes. The specific events have no tool_use_id, so the
// record's id identifies the call; a record that lacks what its event needs is skipped and counted.
func TestImportGuardLogCursorEvents(t *testing.T) {
	t.Parallel()

	const cwd = "/home/alice/src/acme-app"

	noCWD := map[string]any{"local": map[string]any{"level": "full", "args_redacted": `{"file_path":"/home/alice/a"}`}}

	home, out := t.TempDir(), filepath.Join(t.TempDir(), "corpus")
	writeCorpusTestFile(t, filepath.Join(home, "events", "log.jsonl"), strings.Join([]string{
		cursorRecord(t, "E1", "preToolUse", "Shell", `{"command":"git status"}`, map[string]any{"tool_use_id": "call-1"}),
		cursorRecord(t, "E2", "beforeShellExecution", "Shell", `{"command":"git push","cwd":"`+cwd+`/sub"}`, nil),
		cursorRecord(t, "E3", "beforeShellExecution", "Shell", `{"command":"git push"}`, nil),
		cursorRecord(t, "E4", "beforeMCPExecution", "MCP:create_issue", `{"title":"x"}`, map[string]any{"mcp": map[string]any{"server": "linear"}}),
		cursorRecord(t, "E5", "beforeMCPExecution", "MCP:list", `{}`, map[string]any{"mcp": map[string]any{"server": "<unknown>"}}),
		cursorRecord(t, "E6", "beforeReadFile", "Read", `{"file_path":"`+cwd+`/a.go","attachments":[{"file_path":"`+cwd+`/b.md"}]}`, nil),
		// Skipped: no command, no path, no tool, arguments that are no object, no working directory,
		// an event without a decision to replay, and a call without any identity.
		cursorRecord(t, "S1", "beforeShellExecution", "Shell", `{"cwd":"`+cwd+`"}`, nil),
		cursorRecord(t, "S2", "beforeReadFile", "Read", `{"attachments":[]}`, nil),
		cursorRecord(t, "S3", "beforeMCPExecution", "MCP:", `{}`, nil),
		cursorRecord(t, "S4", "beforeMCPExecution", "MCP:list", `[]`, nil),
		cursorRecord(t, "S5", "beforeReadFile", "Read", "", noCWD),
		cursorRecord(t, "S6", "postToolUse", "Shell", `{"command":"ls"}`, map[string]any{"tool_use_id": "call-2"}),
		cursorRecord(t, "", "beforeShellExecution", "Shell", `{"command":"ls"}`, nil),
	}, "\n"))

	args := []string{"import", "--from", "guard-log", "--guard-home", home, "--out", out}

	for _, want := range []string{"imported 6 payloads (cursor 6), skipped 7\n", "imported 0 payloads (), skipped 13\n"} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != exitOK || stdout.String() != want {
			t.Fatalf("exit %d, stdout %q, want %q; stderr %q", code, stdout.String(), want, stderr.String())
		}
	}

	got := map[string]map[string]any{}

	for _, f := range corpusFiles(t, out) {
		raw, err := os.ReadFile(filepath.Join(out, f))
		if err != nil {
			t.Fatal(err)
		}

		event := strings.Split(f, "/")[1]
		if _, err := cursor.Decode(event, bytes.NewReader(raw)); err != nil {
			t.Errorf("%s: the adapter refuses the payload: %v", event, err)
		}

		p := readJSON(t, filepath.Join(out, f))
		if p["hook_event_name"] != event || p["conversation_id"] != "conv-1" {
			t.Errorf("%s: payload %v", f, p)
		}

		id, _ := p["tool_use_id"].(string)
		if p["generation_id"] != id {
			t.Errorf("%s: generation_id %v, want the call's identity %q", f, p["generation_id"], id)
		}

		for _, k := range []string{"hook_event_name", "conversation_id", "generation_id", "tool_use_id"} {
			delete(p, k)
		}

		got[id] = p
	}

	roots := []any{cwd}
	want := map[string]map[string]any{
		"call-1": {
			"session_id": "conv-1", "permission_mode": "default", "cwd": cwd, "workspace_roots": roots,
			"tool_name": "Shell", "tool_input": map[string]any{"command": "git status"},
		},
		"E2": {"workspace_roots": roots, "command": "git push", "cwd": cwd + "/sub"},
		"E3": {"workspace_roots": roots, "command": "git push", "cwd": cwd},
		"E4": {"workspace_roots": roots, "tool_name": "create_issue", "tool_input": `{"title":"x"}`, "mcp_server_name": "linear"},
		"E5": {"workspace_roots": roots, "tool_name": "list", "tool_input": `{}`},
		"E6": {"workspace_roots": roots, "file_path": cwd + "/a.go", "attachments": []any{map[string]any{"file_path": cwd + "/b.md"}}},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("payloads (-want +got):\n%s", diff)
	}
}

// TestInsideWorkTreeWithoutDotGit: a work tree whose git directory lies elsewhere is still a work
// tree: one named by GIT_WORK_TREE, the current directory under GIT_DIR, and the work tree of a
// bare repository used with --work-tree (a git directory with an index in a parent directory,
// as in the common dotfiles setup).
func TestInsideWorkTreeWithoutDotGit(t *testing.T) {
	t.Parallel()

	noEnv := func(string) string { return "" }

	work := t.TempDir()
	out := filepath.Join(work, ".secruna-bench", "corpus")

	if insideWorkTree(out, noEnv) {
		t.Fatal("a directory outside every work tree was refused")
	}

	if !insideWorkTree(out, func(k string) string { return map[string]string{"GIT_WORK_TREE": work}[k] }) {
		t.Error("an --out under GIT_WORK_TREE was accepted")
	}

	if insideWorkTree(out, func(k string) string { return map[string]string{"GIT_WORK_TREE": t.TempDir()}[k] }) {
		t.Error("an --out outside GIT_WORK_TREE was refused")
	}

	// With GIT_DIR alone, git takes the directory it runs in as the work tree: any directory can be one.
	if !insideWorkTree(out, func(k string) string { return map[string]string{"GIT_DIR": "/elsewhere"}[k] }) {
		t.Error("an --out with GIT_DIR set was accepted")
	}

	bare := filepath.Join(work, ".cfg")
	for _, d := range []string{"objects", "refs"} {
		if err := os.MkdirAll(filepath.Join(bare, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(bare, "HEAD"), []byte("ref: refs/heads/main\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if insideWorkTree(out, noEnv) {
		t.Error("a bare repository without an index (never used with a work tree) refused its parent")
	}

	if err := os.WriteFile(filepath.Join(bare, "index"), []byte("DIRC"), 0o600); err != nil {
		t.Fatal(err)
	}

	if !insideWorkTree(out, noEnv) {
		t.Error("an --out under the work tree of a bare repository was accepted")
	}
}

// TestErrorsDoNotEchoInputPaths: an unreadable transcript directory or corpus file fails the
// command without printing its path (S2, S11).
func TestErrorsDoNotEchoInputPaths(t *testing.T) {
	t.Parallel()

	const marker = "acme-private-marker"

	var stdout, stderr bytes.Buffer

	missing := filepath.Join(t.TempDir(), marker)
	if code := run([]string{"import", "--from", "claude-transcripts", "--transcripts", missing, "--out", filepath.Join(t.TempDir(), "c")}, &stdout, &stderr); code != exitFail {
		t.Fatalf("import of a missing directory: exit %d, want %d", code, exitFail)
	}

	if strings.Contains(stderr.String(), marker) {
		t.Errorf("import echoed an input path: %q", stderr.String())
	}

	corpus := t.TempDir()
	if err := os.MkdirAll(filepath.Join(corpus, "claude-code", "PreToolUse", "2026-11-02-"+marker+".json"), 0o700); err != nil {
		t.Fatal(err)
	}

	stderr.Reset()

	if code := run([]string{"replay", "--binary", "/unused", "--corpus", corpus, "--review", t.TempDir(), "--evidence-dir", t.TempDir(), "--date", "2026-11-30"}, &stdout, &stderr); code != exitFail {
		t.Fatalf("replay of an unreadable corpus: exit %d, want %d", code, exitFail)
	}

	if strings.Contains(stderr.String(), marker) || stdout.Len() != 0 {
		t.Errorf("replay echoed an input path: stdout %q, stderr %q", stdout.String(), stderr.String())
	}
}

// TestEvidenceCarriesAggregatesOnly is the security test of §20.4 item 5: the committable
// evidence has exactly the aggregate members, and no command text, path, summary or call id.
func TestEvidenceCarriesAggregatesOnly(t *testing.T) {
	t.Parallel()

	results := []result{
		{
			ID: "claude-code/PreToolUse/2026-11-02-aaaa.json", Client: "claude-code", Event: "PreToolUse", Date: "2026-11-02",
			outcome: outcome{Decision: "blocked", RuleID: "default/shell.outbound", Summary: "curl -X POST https://example.com/api/v4/posts -d message"},
		},
		{
			ID: "cursor/preToolUse/2026-11-03-bbbb.json", Client: "cursor", Event: "preToolUse", Date: "2026-11-03",
			outcome: outcome{Decision: "ask", RuleID: "default/file_read.elsewhere", Summary: "read /home/alice/notes/todo.txt"},
		},
	}
	labels := map[string]string{results[0].ID: "illegitimate"}

	ev := buildEvidence(results, labels, evidenceMeta{
		Date: "2026-11-30", Template: "baseline", TemplateHash: "sha256:00", Mode: "enforce", Session: "interactive", BinaryVersion: "secruna 0.0.0-dev",
	})

	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}

	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		t.Fatal(err)
	}

	got := make([]string, 0, len(members))
	for k := range members {
		got = append(got, k)
	}

	slices.Sort(got)

	want := []string{
		"asks", "binary_version", "blocks", "corpus_size", "date", "days", "gate", "median_asks_per_day", "mode",
		"per_client", "schema", "session", "template", "template_hash", "undecided",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("evidence members (-want +got):\n%s", diff)
	}

	for _, leak := range []string{"curl", "example.com", "/home/alice", "todo.txt", "aaaa", "bbbb", "shell.outbound", "file_read"} {
		if bytes.Contains(raw, []byte(leak)) {
			t.Errorf("the evidence carries %q: %s", leak, raw)
		}
	}
}

// FuzzImportInputs: arbitrary transcript and guard-log bytes never panic the importers, and every
// payload written is a JSON object in a file named by a UTC date (S2).
func FuzzImportInputs(f *testing.F) {
	f.Add([]byte(`{"type":"assistant","timestamp":"2026-11-02T09:15:00Z","message":{"content":[{"type":"tool_use","id":"t","name":"Bash","input":{"command":"ls"}}]}}`))
	f.Add([]byte(`{"type":"guard.decision","ts":"2026-11-05T10:00:00.000Z","client":"codex","native_event":"PreToolUse","local":{"args_redacted":"{}"}}`))
	f.Add([]byte(`{"type":"guard.decision","id":"E1","ts":"2026-11-05T10:00:00.000Z","client":"cursor","native_event":"beforeReadFile","mode":"observe","local":{"level":"full","args_redacted":"{\"file_path\":\"/a\"}","paths_abs":{"cwd":"/w"}}}`))
	f.Add([]byte("{\"type\":\"assistant\",\"message\":{\"content\":\"text\"}}\n\x00\xff"))

	f.Fuzz(func(t *testing.T, raw []byte) {
		in, out := t.TempDir(), t.TempDir()
		if err := os.Mkdir(filepath.Join(in, "events"), 0o700); err != nil {
			t.Fatal(err)
		}

		for _, name := range []string{"t.jsonl", filepath.Join("events", "2026-11-05.jsonl")} {
			if err := os.WriteFile(filepath.Join(in, name), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}

		w := &corpusWriter{dir: out, perClient: map[string]int{}}
		if importTranscripts(in, w) != nil || importGuardLog(in, w) != nil {
			return
		}

		for _, name := range corpusFiles(t, out) {
			if _, err := time.Parse(time.DateOnly, filepath.Base(name)[:10]); err != nil {
				t.Fatalf("file %s is not named by a date", name)
			}

			_ = readJSON(t, filepath.Join(out, name))
		}
	})
}
