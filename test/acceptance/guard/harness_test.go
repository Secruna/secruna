// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package guard

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/secruna/secruna/test/acceptance/guard/guardtest"
)

const (
	maxLine    = 1 << 20                 // bytes of one guard log line the suite parses
	markerSeed = "test/acceptance/guard" // of the token of criterion 7
	pipeFill   = 256 << 10               // bytes that no pipe buffer holds: writing them needs a reader
)

// client is one client of the corpus and the registration its payloads go through.
type client struct {
	name       string // claude-code, cursor, codex: the payload file and explain --client
	hookClient string // --client of the registration
	failClosed bool   // the client has a fail-closed option for a hook that cannot answer
	installs   string // the client of state/applied.json
}

func clients() []client {
	return []client{
		{name: "claude-code", hookClient: "claude-code", failClosed: true, installs: "claude-code"},
		// The Cursor CLI runs the imported Claude Code registration (as in test/integration/clients).
		{name: "cursor", hookClient: "claude-code", failClosed: true, installs: "claude-code"},
		{name: "codex", hookClient: "codex", installs: "codex"},
	}
}

// home is one Guard state home, user home and project for one client and one mode.
type home struct {
	c    client
	dir  string // the test's directory; every file of the run is under it
	home string // SECRUNA_HOME and --home
	user string // HOME of the CLI commands
	repo string // the project, and the working directory of every command
}

func newHome(t *testing.T, c client, mode string) *home {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// SECRUNA_HOME is the default $HOME/.secruna: "guard status" reads only that directory.
	user := filepath.Join(dir, "user")
	h := &home{c: c, dir: dir, home: filepath.Join(user, ".secruna"), user: user, repo: filepath.Join(dir, "projects", "github", "acme-payments-service")}
	applied := `{"schema":"secruna.applied/v1","installs":[{"client":"` + c.installs + `","scope":"user","mode":"` + mode + `","files":[]}]}`
	guardtest.WriteFiles(t, map[string][]byte{
		filepath.Join(h.home, "policy.yaml"):           guardtest.Baseline(t, "../../..", mode),
		filepath.Join(h.home, "state", "applied.json"): []byte(applied),
		filepath.Join(h.repo, ".git", "HEAD"):          []byte("ref: refs/heads/main\n"),
	})
	return h
}

// session is the session switch of a hook run.
type session int

const (
	// interactive is a session that no signal of guard-runtime §5 marks unattended: the
	// payloads carry permission_mode default and env removes the CI variables.
	interactive       session = iota
	unattended                // SECRUNA_UNATTENDED=1
	forcedInteractive         // SECRUNA_TEST_SESSION=interactive, the switch of a testkeys build
	forcedUnattended          // SECRUNA_TEST_SESSION=unattended
)

// env is the environment of every command: base without the CI or Guard variables of the
// caller, HOME and SECRUNA_HOME of this run, the session switch and the injected fault ("" none).
func (h *home) env(base []string, s session, fault string) []string {
	env := guardtest.Env(base, h.user, h.home)
	switch s {
	case interactive:
	case unattended:
		env = append(env, "SECRUNA_UNATTENDED=1")
	case forcedInteractive:
		env = append(env, "SECRUNA_TEST_SESSION=interactive")
	case forcedUnattended:
		env = append(env, "SECRUNA_TEST_SESSION=unattended")
	}
	if fault != "" {
		env = append(env, "SECRUNA_TEST_FAULT="+fault)
	}
	return env
}

// result is what one command printed and how it exited.
type result struct {
	exit           int
	stdout, stderr string
}

func (r result) String() string {
	return fmt.Sprintf("exit=%d stdout=%.400q stderr=%.400q", r.exit, r.stdout, r.stderr)
}

// runCmd runs bin in dir; env, when not nil, makes the environment from the inherited one.
func runCmd(t *testing.T, dir string, env func([]string) []string, stdin []byte, bin string, args ...string) result {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), bin, args...)
	cmd.Dir = dir
	if env != nil {
		cmd.Env = env(cmd.Environ())
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
		t.Fatal(err)
	}
	return result{exit: cmd.ProcessState.ExitCode(), stdout: stdout.String(), stderr: stderr.String()}
}

// hook runs the registration command of the client with payload on standard input.
func (h *home) hook(t *testing.T, bin string, payload []byte, s session, fault string) result {
	t.Helper()
	env := func(base []string) []string { return h.env(base, s, fault) }
	return runCmd(t, h.repo, env, payload, bin, "guard", "hook", "--client", h.c.hookClient, "--event", "PreToolUse", "--home", h.home)
}

// killedHook starts the registration command of the client, writes payload and enough trailing
// white space that the write returns only after the hook has read the payload, and kills the
// hook before the end of its input: a hook process that dies without answering.
func (h *home) killedHook(t *testing.T, bin string, payload []byte) result {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), bin, "guard", "hook", "--client", h.c.hookClient, "--event", "PreToolUse", "--home", h.home)
	cmd.Dir, cmd.Env = h.repo, h.env(cmd.Environ(), interactive, "")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_, werr := stdin.Write(append(bytes.Clone(payload), bytes.Repeat([]byte(" "), pipeFill)...))
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait() // the kill is the error
	if werr != nil {
		t.Fatalf("the hook ended before it read its input: %v", werr)
	}
	return result{exit: cmd.ProcessState.ExitCode(), stdout: stdout.String(), stderr: stderr.String()}
}

// cli runs a secruna command of the CLI in an interactive session.
func (h *home) cli(t *testing.T, bin string, args ...string) result {
	t.Helper()
	return runCmd(t, h.repo, func(base []string) []string { return h.env(base, interactive, "") }, nil, bin, args...)
}

// events returns the records of "guard log --json", or why the command gave none. The event
// files are never read instead: the criterion names the command.
func (h *home) events(t *testing.T, bin string) ([]map[string]any, string) {
	t.Helper()
	r := h.cli(t, bin, "guard", "log", "--json")
	if r.exit != 0 {
		return nil, "guard log --json gave no evidence: " + r.String()
	}
	var events []map[string]any
	sc := bufio.NewScanner(strings.NewReader(r.stdout))
	sc.Buffer(make([]byte, 0, 64<<10), maxLine)
	for sc.Scan() {
		var e map[string]any
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return nil, "guard log --json printed a line that is not a JSON object"
		}
		events = append(events, e)
	}
	return events, ""
}

// decisionFor is the guard.decision record of the tool call id, or nil.
func decisionFor(events []map[string]any, id string) map[string]any {
	for _, e := range events {
		if e["type"] == "guard.decision" && e["tool_use_id"] == id {
			return e
		}
	}
	return nil
}

// call is the substitution of one payload template.
type call struct {
	kind    string // template: shell, read, write, edit, fetch, mcp
	command string // @COMMAND@
	path    string // @PATH@
	id      string // the tool_use_id
}

// payload fills the client's template of testdata/payloads for c.
func (h *home) payload(t *testing.T, c call) []byte {
	t.Helper()
	p := templates(t, h.c.name)[c.kind]
	if p == nil {
		t.Fatalf("testdata/payloads/%s.json has no template %q", h.c.name, c.kind)
	}
	r := strings.NewReplacer("@CWD@", h.repo, "@COMMAND@", c.command, "@PATH@", c.path, "@ID@", c.id, "@SESSION@", "session-"+c.id)
	filled, ok := fill(p, r).(map[string]any)
	if !ok {
		t.Fatalf("template %q is not an object", c.kind)
	}
	out, err := json.Marshal(filled)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// templates decodes testdata/payloads/<client>.json afresh, so that callers may change it.
func templates(t *testing.T, name string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "payloads", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	delete(out, "source")
	return out
}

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

// snapshot is the content hash, size, mode and modification time of every file and directory
// under root, keyed by path.
func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	guardtest.Walk(t, root, func(path string, d fs.DirEntry, data []byte) {
		info, err := d.Info()
		if err != nil {
			t.Fatal(err)
		}
		s := sha256.Sum256(data)
		out[path] = fmt.Sprintf("%s %d %v %d", hex.EncodeToString(s[:]), info.Size(), info.Mode(), info.ModTime().UnixNano())
	})
	return out
}

// changed lists, in path order, the paths whose entry differs between two snapshots.
func changed(before, after map[string]string) []string {
	var out []string
	for p, v := range after {
		if before[p] != v {
			out = append(out, p)
		}
	}
	for p := range before {
		if _, ok := after[p]; !ok {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// builtBinary builds the secruna binary with the tag testkeys (SECRUNA_TEST_FAULT) once per
// test process.
type builtBinary struct {
	once sync.Once
	dir  string
	path string
	err  error
}

var builtOnce builtBinary //nolint:gochecknoglobals // one build shared by the tests of this process; removed by TestMain

// binFlag names a secruna binary to test in place of the one the suite builds; it must be a
// build with the tag testkeys.
var binFlag = flag.String("guard.bin", "", "test this secruna binary (built with -tags=testkeys) instead of building one") //nolint:gochecknoglobals // test flag

func secrunaBinary(t *testing.T) string {
	t.Helper()
	if *binFlag != "" {
		return *binFlag
	}
	builtOnce.once.Do(func() {
		builtOnce.dir, builtOnce.err = os.MkdirTemp("", "acceptance-guard-")
		if builtOnce.err != nil {
			return
		}
		builtOnce.path = filepath.Join(builtOnce.dir, "secruna")
		cmd := exec.CommandContext(t.Context(), "../../../tools/go", "build", "-tags=testkeys", "-o", builtOnce.path, "../../../cmd/secruna")
		if out, err := cmd.CombinedOutput(); err != nil {
			builtOnce.err = fmt.Errorf("build: %w: %s", err, out)
		}
	})
	if builtOnce.err != nil {
		t.Fatal(builtOnce.err)
	}
	return builtOnce.path
}

func TestMain(m *testing.M) {
	code := m.Run()
	if builtOnce.dir != "" {
		_ = os.RemoveAll(builtOnce.dir)
	}
	os.Exit(code)
}
