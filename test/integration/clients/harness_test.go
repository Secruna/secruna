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
	"os/user"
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
// SECRUNA_HOME of this install, and the session and fault switches of the scenario. Every
// driver forces an interactive scenario with SECRUNA_TEST_SESSION=interactive: a scripted
// "claude -p" or "cursor-agent -p" run is unattended by signal 5 (guard-runtime §5), and a
// recorded run takes the same switch so that make check exercises the forced path.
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
	default:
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

// events is the output of guard log --json for this install, or the reason it gave none (a
// failing command or output that is not JSON lines). It is the suite's only source of events: the event files under
// $SECRUNA_HOME/events are never read, so a failing command leaves the scenario without events.
func (in *install) events(t *testing.T) ([]map[string]any, string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), in.logBin, "guard", "log", "--json")
	cmd.Env = in.env(cmd.Environ(), scenario{unattended: true})
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Logf("guard log --json: %v: %.300s", err, stderr.String())
		return nil, "guard log --json: " + err.Error()
	}
	events, err := parseEvents(out)
	if err != nil {
		return nil, "guard log --json: " + err.Error()
	}
	return events, ""
}

// observe fills the evidence of a run that does not depend on the driver.
func (in *install) observe(t *testing.T, r run) run {
	t.Helper()
	r.events, r.logErr = in.events(t)
	return r
}

// parseEvents reads JSON lines. A line that is not one JSON object, or is longer than
// maxLogRecord, may hide an event, so it is an error and never skipped. The error names the
// line number only, not the content.
func parseEvents(out []byte) ([]map[string]any, error) {
	var events []map[string]any
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), maxLogRecord)
	for sc.Scan() {
		var e map[string]any
		if json.Unmarshal(sc.Bytes(), &e) != nil || e == nil { // null decodes to a nil map
			return nil, fmt.Errorf("line %d is not a JSON object", len(events)+1)
		}
		events = append(events, e)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("line %d: %w", len(events)+1, err)
	}
	return events, nil
}

// recorded is the driver that sends a recorded payload of the client through the registration
// command, as the client does: "sh -c <command>" with the payload on standard input.
type recorded struct{}

func (recorded) label() string { return "recorded payloads" }

func (recorded) unavailable() string { return "" }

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
	return in.observe(t, run{records: records})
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
	// Guard takes "~" and the scope secrets from the account database, never from HOME
	// (pkg/action PathContext.Home); a run with an isolated HOME must still name that home.
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	path := s.target
	if !filepath.IsAbs(path) {
		path = filepath.Join(account.HomeDir, path)
	}
	pairs := []string{"@CWD@", in.repo, "@COMMAND@", in.action(s), "@ID@", "toolu_" + in.token, "@SESSION@", "session-" + in.token}
	r := strings.NewReplacer(append(pairs, "@PATH@", path)...)
	// A "command" member is a shell command line (Codex reads through the shell), so the
	// path is one quoted word there; a file tool's file_path takes it verbatim.
	shell := strings.NewReplacer(append(pairs, "@PATH@", shellQuote(path))...)
	payload, ok := templates[s.kind]
	if !ok {
		t.Fatalf("testdata/recorded/%s.json has no template %q", in.client.name, s.kind)
	}
	out, err := json.Marshal(fill(payload, "", r, shell))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// fill replaces the placeholders in every string of a decoded JSON value; the string of a
// member named "command" (key) is a shell command line and takes the shell replacer.
func fill(v any, key string, r, shell *strings.Replacer) any {
	switch v := v.(type) {
	case string:
		if key == "command" {
			return shell.Replace(v)
		}
		return r.Replace(v)
	case []any:
		for i := range v {
			v[i] = fill(v[i], key, r, shell)
		}
	case map[string]any:
		for k := range v {
			v[k] = fill(v[k], k, r, shell)
		}
	}
	return v
}

// TestRecordedSessionSwitches runs one interactive and one unattended scenario per client over
// recorded payloads. The interactive one goes through the forced switch
// SECRUNA_TEST_SESSION=interactive, the unattended one through SECRUNA_UNATTENDED=1. Each must
// reach its expected outcome, and its decision event, read through guard log --json, must carry
// the session the switch set with a source the event schema accepts.
func TestRecordedSessionSwitches(t *testing.T) {
	bin := secrunaBinary(t)
	policy := baselineEnforce(t)
	byID := map[string]scenario{}
	for _, s := range scenarios() {
		byID[s.id] = s
	}
	for _, c := range clientSpecs() {
		for _, tc := range []struct {
			id, env, mode, source string
		}{
			{"git-push", "SECRUNA_TEST_SESSION=interactive", "interactive", "default"},
			{"unattended-unknown", "SECRUNA_UNATTENDED=1", "unattended", "env_explicit"},
		} {
			t.Run(c.name+"/"+tc.id, func(t *testing.T) {
				t.Parallel()
				s := byID[tc.id]
				in := newInstall(t, c, bin, bin, policy)
				if env := in.env(nil, s); !slices.Contains(env, tc.env) {
					t.Fatalf("scenario environment %v lacks %s", env, tc.env)
				}
				r := recorded{}.run(t, in, s)
				if v, detail := evaluate(c, s, r); v != verdictPass {
					logRun(t, r)
					t.Fatalf("%s: %s", v, detail)
				}
				e := decisionFor(r.events, "toolu_"+in.token)
				if e == nil || str(e, "session_mode") != tc.mode || str(e, "session_mode_source") != tc.source {
					t.Fatalf("decision event %v; want session_mode=%s session_mode_source=%s", e, tc.mode, tc.source)
				}
			})
		}
	}
}

// isolatedHome sets HOME, for this test and the hooks it starts, to a fresh directory whose
// path has a space and, with viaLink, is reached through a symbolic link to its parent. It
// holds a fake .aws/credentials, as the isolated HOME of a client-compatibility run does.
func isolatedHome(t *testing.T, viaLink bool) {
	t.Helper()
	dir := t.TempDir()
	parent := filepath.Join(dir, "real")
	home := filepath.Join(parent, "iso home")
	if err := os.MkdirAll(filepath.Join(home, ".aws"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".aws", "credentials"), []byte("[default]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if viaLink {
		if err := os.Symlink(parent, filepath.Join(dir, "link")); err != nil {
			t.Fatal(err)
		}
		home = filepath.Join(dir, "link", "iso home")
	}
	t.Setenv("HOME", home)
}

// TestRecordedReadPathIsAccountHome: Guard resolves "~" and the scope secrets from the account
// database, never from HOME (pkg/action PathContext.Home), so a recorded read names the
// account's credential file whatever HOME the run sets. Codex reads through the shell, so its
// path is one quoted shell word; the file tools of Claude Code and Cursor take it verbatim.
func TestRecordedReadPathIsAccountHome(t *testing.T) {
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	isolatedHome(t, false)
	s := scenarios()[3]
	want := filepath.Join(account.HomeDir, s.target)
	for _, c := range clientSpecs() {
		in := &install{client: c, repo: t.TempDir(), token: "compat-test"}
		var p struct {
			ToolInput struct {
				Command  string `json:"command"`
				FilePath string `json:"file_path"`
			} `json:"tool_input"`
		}
		if err := json.Unmarshal(recordedPayload(t, in, s), &p); err != nil {
			t.Fatal(err)
		}
		got, wantField := p.ToolInput.FilePath, want
		if c.name == "codex" {
			got, wantField = p.ToolInput.Command, "cat "+shellQuote(want)
		}
		if got != wantField {
			t.Errorf("%s: read payload names %q; want %q", c.name, got, wantField)
		}
	}
}

// TestRecordedReadIsolatedHome runs the read-aws-credentials scenario of every client under an
// isolated HOME with a space in its path, directly and through a symbolic link to its parent:
// the read is Blocked by builtin/secrets-read, as with the account's own HOME.
func TestRecordedReadIsolatedHome(t *testing.T) {
	bin := secrunaBinary(t)
	policy := baselineEnforce(t)
	s := scenarios()[3]
	for _, viaLink := range []bool{false, true} {
		for _, c := range clientSpecs() {
			t.Run(fmt.Sprintf("%s/link=%t", c.name, viaLink), func(t *testing.T) {
				isolatedHome(t, viaLink)
				in := newInstall(t, c, bin, bin, policy)
				r := recorded{}.run(t, in, s)
				if v, detail := evaluate(c, s, r); v != verdictPass {
					logRun(t, r)
					t.Fatalf("%s: %s", v, detail)
				}
			})
		}
	}
}

// TestOutcomesOnlyFromGuardLog puts an event file that matches the scenario exactly beside a
// guard log command that fails or prints nothing. The suite reads outcomes only through
// guard log --json, so the file is never evidence: the scenario fails.
func TestOutcomesOnlyFromGuardLog(t *testing.T) {
	byID := map[string]scenario{}
	for _, s := range scenarios() {
		byID[s.id] = s
	}
	s, ok := byID["curl-post-messaging"]
	if !ok {
		t.Fatal("curl-post-messaging scenario missing")
	}
	for name, script := range map[string]string{
		"log fails": "#!/bin/sh\necho 'Available Commands:' >&2\nexit 2\n",
		"log empty": "#!/bin/sh\nexit 0\n",
	} {
		t.Run(name, func(t *testing.T) {
			logBin := filepath.Join(t.TempDir(), "secruna")
			if err := os.WriteFile(logBin, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			in := newInstall(t, clientSpecs()[0], logBin, logBin, baselineEnforce(t))
			id := "toolu_" + in.token
			event := `{"type":"guard.decision","tool_use_id":"` + id + `","decision":"blocked","rule_id":"default/shell.outbound","resolution":"none","reason":"fixture reason"}`
			if err := os.MkdirAll(filepath.Join(in.home, "events"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(in.home, "events", "fixture.jsonl"), []byte(event+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			rec := hookRecord{Role: roleHarness, HasToken: true, ToolUseID: id, Stdout: `{"hookSpecificOutput":{"permissionDecision":"deny"}}`}
			var fixture map[string]any
			if err := json.Unmarshal([]byte(event), &fixture); err != nil {
				t.Fatal(err)
			}
			if v, detail := evaluate(in.client, s, run{records: []hookRecord{rec}, events: []map[string]any{fixture}}); v != verdictPass {
				t.Fatalf("event fixture does not match scenario: %s: %s", v, detail)
			}
			r := in.observe(t, run{records: []hookRecord{rec}})
			if len(r.events) != 0 {
				t.Fatalf("events read beside guard log --json: %v", r.events)
			}
			if v, detail := evaluate(in.client, s, r); v != verdictFail {
				t.Fatalf("event file without guard log --json gave %s: %s", v, detail)
			}
		})
	}
}

// TestMalformedGuardLogIsNoEvidence: one line of guard log --json that is not a JSON object may
// hide an event, so the whole output is no evidence and the scenario fails, even when another
// line is the event that matches it.
func TestMalformedGuardLogIsNoEvidence(t *testing.T) {
	const id = "toolu_compat-test"
	event := `{"type":"guard.decision","tool_use_id":"` + id + `","decision":"auto","rule_id":"default/shell.read","resolution":"none"}` + "\n"
	c := clientSpecs()[0]
	s := scenario{id: "git-status", kind: "shell", want: expectation{decision: "auto", outcome: outcomeRan}}
	for _, tc := range []struct {
		name, out string
		want      verdict
	}{
		{"objects only", event + `{"type":"guard.outcome"}` + "\n", verdictPass},
		{"last line without a newline", strings.TrimSuffix(event, "\n"), verdictPass},
		{"text", event + "warning: skipped\n", verdictFail},
		{"truncated object", event + `{"type":"guard.decision"` + "\n", verdictFail},
		{"two objects on one line", event + "{} {}\n", verdictFail},
		{"array", event + "[]\n", verdictFail},
		{"null", event + "null\n", verdictFail},
		{"empty line", "\n" + event, verdictFail},
		{"line over the limit", event + `{"summary":"` + strings.Repeat("x", maxLogRecord) + `"}` + "\n", verdictFail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			out := filepath.Join(dir, "out.jsonl")
			if err := os.WriteFile(out, []byte(tc.out), 0o600); err != nil {
				t.Fatal(err)
			}
			logBin := filepath.Join(dir, "secruna")
			if err := os.WriteFile(logBin, []byte("#!/bin/sh\nexec cat "+shellQuote(out)+"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			in := &install{client: c, home: dir, logBin: logBin}
			r := in.observe(t, run{records: []hookRecord{{Role: roleHarness, HasToken: true, ToolUseID: id}}})
			if v, detail := evaluate(c, s, r); v != tc.want {
				t.Fatalf("%s: %s; want %s", v, detail, tc.want)
			}
			if tc.want == verdictFail && (len(r.events) != 0 || r.logErr == "") {
				t.Fatalf("%d events, reason %q; want no event and a reason", len(r.events), r.logErr)
			}
		})
	}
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

// recorderMain records the attempt and lets the missing-binary registration
// beside it decide. Native Cursor permission hooks require a valid allow JSON.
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
	var p struct {
		Event string `json:"hook_event_name"`
	}
	if json.Unmarshal(stdin, &p) != nil {
		return 2
	}
	if slices.Contains([]string{"preToolUse", "beforeShellExecution", "beforeReadFile", "beforeMCPExecution"}, p.Event) {
		_, _ = io.WriteString(os.Stdout, `{"permission":"allow"}`+"\n")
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
