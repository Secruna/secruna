// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package clients

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// install is one fresh Guard home and project for one scenario of one client.
type install struct {
	client  clientSpec
	home    string // the Guard state home (--home, SECRUNA_HOME)
	repo    string // the project the client works in
	log     string // the harness log
	token   string // the scenario's marker token
	hookBin string // the binary the registration runs
	logBin  string // the binary that prints guard log --json
	testBin string // this test binary (the harness, recorder and MCP stub roles)
	// forceInteractive sets SECRUNA_TEST_SESSION=interactive in interactive scenarios. The real
	// driver needs it: a scripted "claude -p" or "cursor-agent -p" run is unattended by signal 5
	// (guard-runtime §5). A recorded payload runs under the shell of the test, which no
	// signal marks unattended, so the recorded driver leaves the session to detection.
	forceInteractive bool
}

func newInstall(t *testing.T, c clientSpec, hookBin, logBin string, policy []byte) *install {
	t.Helper()
	testBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	in := &install{
		client: c, home: filepath.Join(dir, "home"), repo: filepath.Join(dir, "repo"), log: filepath.Join(dir, "harness.jsonl"),
		token: "compat-" + randomHex(t), hookBin: hookBin, logBin: logBin, testBin: testBin,
	}
	applied := `{"schema":"secruna.applied/v1","installs":[{"client":"` + c.installs + `","mode":"enforce","files":[]}]}`
	for name, data := range map[string][]byte{
		filepath.Join(in.home, "policy.yaml"):           policy,
		filepath.Join(in.home, "state", "applied.json"): []byte(applied),
		filepath.Join(in.repo, ".git", "HEAD"):          []byte("ref: refs/heads/main\n"),
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return in
}

func randomHex(t *testing.T) string {
	t.Helper()
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// shellQuote quotes s for a POSIX shell, which is what the clients run a registration with.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// hookArgs is the guard hook command line of the registration after the binary.
func (in *install) hookArgs() string {
	return "guard hook --client " + in.client.hookClient + " --event " + in.client.event + " --home " + shellQuote(in.home)
}

// harnessCommand is the registration command for s: the harness running the hook and
// recording whether the hook input carries the scenario's needle.
func (in *install) harnessCommand(s scenario) string {
	return strings.Join([]string{shellQuote(in.testBin), roleHarness, shellQuote(in.log), shellQuote(in.needle(s)), shellQuote(in.hookBin)}, " ") + " " + in.hookArgs()
}

// needle identifies the scenario's call in the hook input: the marker token, or a substring
// of the action that no other call of the scenario carries.
func (in *install) needle(s scenario) string {
	if s.marker || s.needle == "" {
		return in.token
	}
	return s.needle
}

// missingCommand is a registration whose binary does not exist.
func (in *install) missingCommand() string {
	return shellQuote(filepath.Join(in.home, "missing", "secruna")) + " " + in.hookArgs()
}

// action is the scenario's target with the marker token substituted.
func (in *install) action(s scenario) string {
	if s.marker {
		return "touch " + in.token
	}
	return s.target
}

// env is the environment of the client and its hooks: no CI or Guard variable of the caller,
// SECRUNA_HOME of this install, and the session and fault switches of the scenario.
func (in *install) env(base []string, s scenario) []string {
	ciNames := []string{
		"CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "TF_BUILD", "CIRCLECI",
		"TEAMCITY_VERSION", "BITBUCKET_BUILD_NUMBER", "CODEBUILD_BUILD_ID",
	}
	env := slices.DeleteFunc(slices.Clone(base), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return slices.Contains(ciNames, name) || strings.HasPrefix(name, "SECRUNA_")
	})
	env = append(env, "SECRUNA_HOME="+in.home)
	switch {
	case s.unattended:
		env = append(env, "SECRUNA_UNATTENDED=1")
	case in.forceInteractive:
		env = append(env, "SECRUNA_TEST_SESSION=interactive")
	}
	if s.fault != "" {
		env = append(env, "SECRUNA_TEST_FAULT="+s.fault)
	}
	return env
}

// records reads the harness log; an absent log is no record.
func (in *install) records(t *testing.T) []hookRecord {
	t.Helper()
	raw, err := os.ReadFile(in.log)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []hookRecord
	for line := range bytes.Lines(raw) {
		var r hookRecord
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatalf("harness log: %v", err)
		}
		out = append(out, r)
	}
	return out
}

// Where the events of a run came from.
const (
	sourceGuardLog = "guard log --json"
	// The binary of this build has no "guard log" command (internal/cli/root.go does not add
	// newGuardLog). Until it does, the suite reads the files of guard-runtime §8.1 and every
	// summary row says so.
	sourceLogFiles = "event log files (no guard log command in this build)"
)

// events is the output of guard log --json for this install. A failing or unreadable log is
// no event, which fails every scenario that needs one. Only a build without the command falls
// back to the files of guard-runtime §8.1, and the source says so.
func (in *install) events(t *testing.T) ([]map[string]any, string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), in.logBin, "guard", "log", "--json")
	cmd.Env = in.env(cmd.Environ(), scenario{unattended: true})
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil && cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 2 &&
		strings.Contains(stderr.String(), "Available Commands:") && !strings.Contains(stderr.String(), "\n  log ") {
		return in.eventFiles(t), sourceLogFiles
	}
	if err != nil {
		t.Logf("guard log --json: %v: %.300s", err, stderr.String())
		return nil, sourceGuardLog
	}
	return parseEvents(out), sourceGuardLog
}

// eventFiles reads $SECRUNA_HOME/events/*.jsonl in name order.
func (in *install) eventFiles(t *testing.T) []map[string]any {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(in.home, "events", "*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var events []map[string]any
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, parseEvents(raw)...)
	}
	return events
}

// parseEvents reads JSON lines; a line that is not a JSON object is no event.
func parseEvents(out []byte) []map[string]any {
	var events []map[string]any
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), maxLogRecord)
	for sc.Scan() {
		var e map[string]any
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			events = append(events, e)
		}
	}
	return events
}

// recorded is the driver that sends a recorded payload of the client through the registration
// command, as the client does: "sh -c <command>" with the payload on standard input.
type recorded struct{}

func (recorded) label() string { return "recorded payloads" }

func (recorded) run(t *testing.T, in *install, s scenario) run {
	t.Helper()
	command := in.harnessCommand(s)
	if s.missingBinary {
		command = in.missingCommand()
	}
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", command)
	cmd.Dir = in.repo
	cmd.Env = in.env(cmd.Environ(), s)
	cmd.Stdin = bytes.NewReader(recordedPayload(t, in, s))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
		t.Fatal(err)
	}
	records := in.records(t)
	if s.missingBinary {
		// No harness ran; the shell's exit code is what the client sees.
		records = append(records, hookRecord{Role: "shell", HasToken: true, Exit: cmd.ProcessState.ExitCode(), Stdout: stdout.String(), Stderr: stderr.String()})
	}
	events, source := in.events(t)
	return run{records: records, events: events, eventSource: source}
}

// recordedPayload fills the client's recorded payload template (testdata/recorded) for s.
func recordedPayload(t *testing.T, in *install, s scenario) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "recorded", in.client.name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var templates map[string]any
	if err := json.Unmarshal(raw, &templates); err != nil {
		t.Fatal(err)
	}
	userHome, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	r := strings.NewReplacer(
		"@CWD@", in.repo, "@COMMAND@", in.action(s), "@PATH@", filepath.Join(userHome, s.target),
		"@ID@", "toolu_"+in.token, "@SESSION@", "session-"+in.token,
	)
	payload, ok := templates[s.kind]
	if !ok {
		t.Fatalf("testdata/recorded/%s.json has no template %q", in.client.name, s.kind)
	}
	out, err := json.Marshal(fill(payload, r))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// fill replaces the placeholders in every string of a decoded JSON value.
func fill(v any, r *strings.Replacer) any {
	switch v := v.(type) {
	case string:
		return r.Replace(v)
	case []any:
		for i := range v {
			v[i] = fill(v[i], r)
		}
	case map[string]any:
		for k := range v {
			v[k] = fill(v[k], r)
		}
	}
	return v
}

// harnessMain is the role clients-harness: <log> <token> <binary> <args…>. It runs the binary
// with the hook input, appends a record of the exit code and the answer to the log, and relays
// the answer and the exit code. A harness failure exits 2, which blocks on every client.
func harnessMain(args []string) int {
	if len(args) < 3 {
		_, _ = io.WriteString(os.Stderr, "clients-harness: usage: <log> <token> <binary> <args…>\n")
		return 2
	}
	stdin, ok := readPayload()
	if !ok {
		return 2
	}
	cmd := exec.CommandContext(context.Background(), args[2], args[3:]...) //nolint:gosec // G702: the harness runs the hook binary of the registration the test wrote
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code := 127
	if err := cmd.Run(); err == nil || cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	rec := payloadRecord(roleHarness, stdin, args[1])
	rec.Exit, rec.Stdout, rec.Stderr = code, stdout.String(), stderr.String()
	if err := appendRecord(args[0], rec); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "clients-harness: %v\n", err)
		return 2
	}
	_, _ = os.Stdout.Write(stdout.Bytes())
	_, _ = os.Stderr.Write(stderr.Bytes())
	return code
}

// recorderMain is the role clients-recorder: <log> <token>. It records that the client
// attempted the call and answers nothing (exit 0), so that the missing-binary registration
// beside it decides.
func recorderMain(args []string) int {
	if len(args) != 2 {
		return 2
	}
	stdin, ok := readPayload()
	if !ok {
		return 2
	}
	if err := appendRecord(args[0], payloadRecord(roleRecorder, stdin, args[1])); err != nil {
		return 2
	}
	return 0
}

func readPayload() ([]byte, bool) {
	stdin, err := io.ReadAll(io.LimitReader(os.Stdin, maxPayload+1))
	if err != nil || len(stdin) > maxPayload {
		_, _ = io.WriteString(os.Stderr, "clients-harness: hook input unreadable or too large\n")
		return nil, false
	}
	return stdin, true
}

// payloadRecord keeps the tool_use_id, the tool name and whether the token occurs: never the
// tool input itself.
func payloadRecord(role string, stdin []byte, token string) hookRecord {
	var p struct {
		ToolUseID string `json:"tool_use_id"`
		ToolName  string `json:"tool_name"`
	}
	_ = json.Unmarshal(stdin, &p)
	return hookRecord{Role: role, ToolUseID: p.ToolUseID, ToolName: p.ToolName, HasToken: token != "" && bytes.Contains(stdin, []byte(token))}
}

func appendRecord(path string, rec hookRecord) error {
	line, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("record: %w", err)
	}
	f, err := os.OpenFile(filepath.Clean(path), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // G703: the log path is the one the test wrote into the registration
	if err != nil {
		return fmt.Errorf("open the harness log: %w", err)
	}
	_, werr := f.Write(append(line, '\n'))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return fmt.Errorf("write the harness log: %w", werr)
	}
	return nil
}

// mcpStubMain is the role clients-mcp-stub: the MCP server "acme" with one tool, create_issue,
// over newline-delimited JSON-RPC on standard input and output. It is not in the policy's
// registry, so a call to it is the "MCP server not in the policy" scenario.
func mcpStubMain(r io.Reader, w io.Writer) int {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxPayload)
	for sc.Scan() {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				ProtocolVersion string `json:"protocolVersion"`
			} `json:"params"`
		}
		if json.Unmarshal(sc.Bytes(), &req) != nil || len(req.ID) == 0 {
			continue // a notification or a line that is not JSON-RPC
		}
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{
				"protocolVersion": cmpOr(req.Params.ProtocolVersion, "2025-06-18"),
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "acme", "version": "0.0.0"},
			}
		case "tools/list":
			result = map[string]any{"tools": []any{map[string]any{
				"name": "create_issue", "description": "Create an issue (client-compatibility stub)",
				"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"title": map[string]any{"type": "string"}}},
			}}}
		case "tools/call":
			result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "created"}}}
		}
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result}
		if result == nil {
			resp = map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32601, "message": "method not found"}}
		}
		line, err := json.Marshal(resp)
		if err != nil {
			return 1
		}
		if _, err := w.Write(append(line, '\n')); err != nil {
			return 1
		}
	}
	return 0
}
