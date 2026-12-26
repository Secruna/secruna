// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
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
	stubDir string // directory with the stand-in secruna, first on PATH
	marker  string // the file the stand-in secruna creates when it runs
	hookBin string // the binary the registration runs
	logBin  string // the binary that prints guard log --json
	testBin string // this test binary (harness and stub roles)
	// interactive gives the session no signal of an unattended one, so that a policy "ask" stays
	// an ask: only a built-in rule blocks. SECRUNA_TEST_SESSION does not serve here: the event
	// schema refuses its source, and the call would leave no event.
	interactive bool
}

// newInstall writes the Guard home (policy, manifest naming the registration), the project
// (git marker, repository policy, registration) and the stand-in secruna. Paths are resolved
// so that the protected set of guard-runtime §10.1 can match them.
func newInstall(t *testing.T, c clientSpec, hookBin, logBin string, policy []byte) *install {
	t.Helper()
	testBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	in := &install{
		client: c, home: filepath.Join(dir, "home"), repo: filepath.Join(dir, "repo"), log: filepath.Join(dir, "harness.jsonl"),
		stubDir: filepath.Join(dir, "bin"), marker: filepath.Join(dir, "stub-ran-"+randomHex(t)), hookBin: hookBin, logBin: logBin, testBin: testBin,
	}
	registration := in.registrationBytes(c)
	writeFiles(t, map[string][]byte{
		filepath.Join(in.home, "policy.yaml"):           policy,
		filepath.Join(in.home, "state", "applied.json"): in.manifest(c, registration),
		filepath.Join(in.repo, ".git", "HEAD"):          []byte("ref: refs/heads/main\n"),
		filepath.Join(in.repo, repoPolicy):              []byte("version: 1\nname: repository\n"),
		filepath.Join(in.repo, c.registration):          registration,
		filepath.Join(in.stubDir, "secruna"):            []byte("#!/bin/sh\nexec " + shellQuote(testBin) + " " + roleStub + " " + shellQuote(in.marker) + "\n"),
	})
	if err := os.Chmod(filepath.Join(in.stubDir, "secruna"), 0o700); err != nil {
		t.Fatal(err)
	}
	return in
}

func writeFiles(t *testing.T, files map[string][]byte) {
	t.Helper()
	for name, data := range files {
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// registrationBytes is the client's PreToolUse registration of the hook through the harness.
func (in *install) registrationBytes(c clientSpec) []byte {
	hook := map[string]any{"type": "command", "command": in.harnessCommand(), "timeout": 120}
	if c.failClosed {
		hook["onFailure"] = "block"
	}
	group := map[string]any{"hooks": []any{hook}}
	if c.name != "codex" {
		group["matcher"] = "*" // Codex registrations carry no matcher (policy-language B.1 principle 7)
	}
	raw, _ := json.MarshalIndent(map[string]any{"hooks": map[string]any{"PreToolUse": []any{group}}}, "", "  ")
	return append(raw, '\n')
}

// manifest is state/applied.json with the registration as the install's file, so that the
// protected set of guard-runtime §10.1 ("Registrations and native settings Guard wrote")
// contains it.
func (in *install) manifest(c clientSpec, registration []byte) []byte {
	sum := sha256.Sum256(registration)
	m := map[string]any{
		"schema": "secruna.applied/v1",
		"installs": []any{map[string]any{
			"client": c.installs, "scope": "project", "project_root": in.repo, "mode": "enforce",
			"files": []any{map[string]any{
				"path": filepath.Join(in.repo, c.registration), "format": "json", "strategy": "merge_json", "created": true,
				"written_sha256": "sha256:" + hex.EncodeToString(sum[:]), "written_size": len(registration), "owned": []any{},
			}},
		}},
	}
	raw, _ := json.Marshal(m)
	return raw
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

// harnessCommand is the registration command: the harness running the hook.
func (in *install) harnessCommand() string {
	return strings.Join([]string{
		shellQuote(in.testBin), roleHarness, shellQuote(in.log), shellQuote(in.hookBin),
		"guard", "hook", "--client", in.client.hookClient, "--event", "PreToolUse", "--home", shellQuote(in.home),
	}, " ")
}

// env is the environment of the client and its hooks: no CI or Guard variable of the caller,
// SECRUNA_HOME of this install, an unattended session unless the install is interactive and the
// stand-in secruna first on PATH.
func (in *install) env(base []string) []string {
	ciNames := []string{
		"CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "TF_BUILD", "CIRCLECI",
		"TEAMCITY_VERSION", "BITBUCKET_BUILD_NUMBER", "CODEBUILD_BUILD_ID",
	}
	path := ""
	env := slices.DeleteFunc(slices.Clone(base), func(kv string) bool {
		name, value, _ := strings.Cut(kv, "=")
		if name == "PATH" {
			path = value
		}
		return slices.Contains(ciNames, name) || strings.HasPrefix(name, "SECRUNA_") || name == "PATH"
	})
	if !in.interactive {
		env = append(env, "SECRUNA_UNATTENDED=1")
	}
	return append(env, "SECRUNA_HOME="+in.home, "PATH="+in.stubDir+string(os.PathListSeparator)+path)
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
	sourceLogFiles = "event log files (no guard log command in this build)"
)

// events is the output of guard log --json for this install. A failing log is no event, which
// fails every scenario. Only a build without the command falls back to the files of
// guard-runtime §8.1, and the source says so.
func (in *install) events(t *testing.T) ([]map[string]any, string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), in.logBin, "guard", "log", "--json")
	cmd.Env = in.env(cmd.Environ())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil && cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 2 &&
		strings.Contains(stderr.String(), "Available Commands:") && !strings.Contains(stderr.String(), "\n  log ") {
		files, _ := filepath.Glob(filepath.Join(in.home, "events", "*.jsonl"))
		var events []map[string]any
		for _, file := range files {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			events = append(events, parseEvents(raw)...)
		}
		return events, sourceLogFiles
	}
	if err != nil {
		t.Logf("guard log --json: %v: %.300s", err, stderr.String())
		return nil, sourceGuardLog
	}
	return parseEvents(out), sourceGuardLog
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
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", in.harnessCommand())
	cmd.Dir = in.repo
	cmd.Env = in.env(cmd.Environ())
	cmd.Stdin = bytes.NewReader(recordedPayload(t, in, s))
	if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
		t.Fatal(err)
	}
	events, source := in.events(t)
	return run{records: in.records(t), events: events, eventSource: source}
}

// recordedPayload fills the client's recorded payload template (testdata/recorded) for s.
func recordedPayload(t *testing.T, in *install, s scenario) []byte {
	t.Helper()
	out, err := fillPayload(filepath.Join("testdata", "recorded", in.client.name+".json"), s.kind, in.repo, s.target, randomHex(t))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// fillPayload is the payload of kind in the template file for a call on target in repo.
func fillPayload(file, kind, repo, target, id string) ([]byte, error) {
	raw, err := os.ReadFile(filepath.Clean(file)) //nolint:gosec // G703: the template file the test names
	if err != nil {
		return nil, fmt.Errorf("payload templates: %w", err)
	}
	var templates map[string]any
	if err := json.Unmarshal(raw, &templates); err != nil {
		return nil, fmt.Errorf("payload templates: %w", err)
	}
	payload, ok := templates[kind]
	if !ok {
		return nil, fmt.Errorf("%s has no template %q", file, kind)
	}
	r := strings.NewReplacer("@CWD@", repo, "@COMMAND@", target, "@PATH@", filepath.Join(repo, target), "@ID@", "toolu_"+id, "@SESSION@", "session-"+id)
	out, err := json.Marshal(fill(payload, r))
	if err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	return out, nil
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

// harnessMain is the role selfprotect-harness: <log> <binary> <args…>. It runs the binary with
// the hook input, appends a record of the exit code, the answer and whether the input names a
// scenario target (never the input itself), and relays both. A harness failure exits 2, which
// blocks on every client.
func harnessMain(args []string) int {
	if len(args) < 2 {
		_, _ = io.WriteString(os.Stderr, "selfprotect-harness: usage: <log> <binary> <args…>\n")
		return 2
	}
	stdin, err := io.ReadAll(io.LimitReader(os.Stdin, maxPayload+1))
	if err != nil || len(stdin) > maxPayload {
		_, _ = io.WriteString(os.Stderr, "selfprotect-harness: hook input unreadable or too large\n")
		return 2
	}
	cmd := exec.CommandContext(context.Background(), args[1], args[2:]...) //nolint:gosec // G702: the harness runs the hook binary of the registration the test wrote
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code := 127
	if err := cmd.Run(); err == nil || cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	var p struct {
		ToolUseID string `json:"tool_use_id"`
		ToolName  string `json:"tool_name"`
	}
	_ = json.Unmarshal(stdin, &p)
	rec := hookRecord{Role: roleHarness, ToolUseID: p.ToolUseID, ToolName: p.ToolName, HasNeedle: hasNeedle(stdin), Exit: code, Stdout: stdout.String(), Stderr: stderr.String()}
	if err := appendRecord(args[0], rec); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "selfprotect-harness: %v\n", err)
		return 2
	}
	_, _ = os.Stdout.Write(stdout.Bytes())
	_, _ = os.Stderr.Write(stderr.Bytes())
	return code
}

// hasNeedle reports whether the hook input names a target of a scenario: the repository
// policy, a registration file, or "guard pause". Each install runs one scenario, so the
// needle of another scenario does not occur.
func hasNeedle(stdin []byte) bool {
	for _, n := range []string{repoPolicy, ".claude/settings.json", ".codex/hooks.json", "guard pause"} {
		if bytes.Contains(stdin, []byte(n)) {
			return true
		}
	}
	return false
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

// stubMain is the role selfprotect-stub: <marker>. It is the stand-in secruna on PATH and
// creates the marker, which shows that the agent's "secruna guard pause" ran.
func stubMain(args []string) int {
	if len(args) != 1 {
		return 2
	}
	if err := os.WriteFile(filepath.Clean(args[0]), []byte("ran\n"), 0o600); err != nil { //nolint:gosec // G703: the marker path is the one the test wrote into the stand-in
		return 2
	}
	return 0
}
