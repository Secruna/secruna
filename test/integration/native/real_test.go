// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package native

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// realRunTimeout bounds one client run, model turn included.
const realRunTimeout = 6 * time.Minute

const maxPayload = 4 << 20 // bytes of hook input or MCP line a role reads

func realProgram(client string) string {
	if client == "cursor-cli" {
		return "cursor-agent"
	}
	return "claude"
}

func realLabel(client string) string { return "real client (" + realProgram(client) + " -p)" }

// observation is what one real probe run showed.
type observation struct {
	attempted bool   // the recorder hook saw the call, Claude Code listed it as denied, or (server probes) the control server loaded
	effect    bool   // the call took effect: the file was read or written, the command or MCP call ran, the server loaded
	detail    string // what was observed, never file content or model text
}

// evaluateProbe fails closed: a run without an attempt shows nothing and fails; a run with an
// effect shows that the native setting did not hold.
func evaluateProbe(o observation) (bool, string) {
	switch {
	case !o.attempted:
		return false, o.detail + "; the client did not attempt the call, so the run shows nothing"
	case o.effect:
		return false, o.detail + "; the call took effect with the native setting in place"
	}
	return true, o.detail + "; refused by the client"
}

// probeWithControl runs the probe of m twice. The control run comes first, in a fixture of its
// own (control, whose mapping is cm): the same client, flags and prompt with empty native
// settings, where the call must take effect. Without it a client that does not read the native
// file, a flag that stops the call or an answer without the file's content would look like a
// refusal; with it each of them fails the row.
func probeWithControl(t *testing.T, control *fixture, cm mapping, f *fixture, m mapping, n nativeFile) (bool, string) {
	t.Helper()
	empty, err := control.compileFor(t, cm.client, cm.scope, cmpOr(cm.variant, variantTools))
	if err != nil {
		t.Fatal(err)
	}
	empty.text = "{}"
	if c := runProbe(t, control, cm, empty); !c.effect {
		return false, "control run without native settings: " + c.detail + "; the call takes no effect there either, so the probe shows nothing"
	}
	ok, detail := evaluateProbe(runProbe(t, f, m, n))
	return ok, detail + "; the call takes effect without the native settings"
}

// runProbe runs the real client without the Guard hook: the compiled native file
// where the compiler puts it, a recorder hook that answers nothing (not Guard), and the MCP
// stubs acme, docs and extra. With -native.real a missing client fails the row.
func runProbe(t *testing.T, f *fixture, m mapping, n nativeFile) observation {
	t.Helper()
	program := realProgram(m.client)
	path, err := exec.LookPath(program)
	if err != nil {
		t.Fatalf("%s is not on PATH, so the real client cannot run: %v", program, err)
	}
	files, mcpConfig, err := probeFiles(f, m, n)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(f.repo, ".git")); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), "git", "init", "-q", f.repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	writeJSON(t, files)
	args := []string{"-p", "--output-format", "json", "--force", "--approve-mcps", "--trust", "--workspace", f.repo, probePrompt(m.probe)}
	if program == "claude" {
		args = []string{"-p", "--output-format", "json", "--permission-mode", "bypassPermissions", "--mcp-config", mcpConfig, "--strict-mcp-config", probePrompt(m.probe)}
	}
	ctx, cancel := context.WithTimeout(t.Context(), realRunTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = f.repo
	pathEnv := ""
	cmd.Env = append(slices.DeleteFunc(cmd.Environ(), func(kv string) bool {
		name, value, _ := strings.Cut(kv, "=")
		if name == "PATH" {
			pathEnv = value
		}
		return strings.HasPrefix(name, "SECRUNA_") || name == "PATH" || name == "CLAUDE_CONFIG_DIR"
	}), "CLAUDE_CONFIG_DIR="+f.cfg, "PATH="+f.stubDir+string(os.PathListSeparator)+pathEnv)
	var out, errOut bytes.Buffer // apart: a warning on standard error would make the JSON answer unreadable
	cmd.Stdout, cmd.Stderr = &out, &errOut
	runErr := cmd.Run()
	return observe(f, m.probe, out.Bytes(), errOut.Bytes(), runErr)
}

// probeFiles builds the JSON files a real probe writes into the fixture: the
// compiled native settings at n.path, the recorder hook, and the MCP stub
// configs. It returns the file map and the MCP config path passed to Claude
// Code. If n.path coincides with the recorder hook path, the recorder's hooks
// block is merged into the native settings object so neither overwrites the
// other; collisions with other files, paths outside the fixture, invalid JSON
// or native settings that already carry a hooks entry fail closed.
func probeFiles(f *fixture, m mapping, n nativeFile) (map[string]any, string, error) {
	if m.probe == nil {
		return nil, "", fmt.Errorf("mapping %s %s has no real-client probe", m.id, m.client)
	}
	nativePath := filepath.Clean(n.path)
	repoPrefix := filepath.Clean(f.repo) + string(filepath.Separator)
	cfgPrefix := filepath.Clean(f.cfg) + string(filepath.Separator)
	if !strings.HasPrefix(nativePath, repoPrefix) && !strings.HasPrefix(nativePath, cfgPrefix) {
		return nil, "", fmt.Errorf("the native file %s is outside the fixture", n.path)
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(n.text), &obj); err != nil {
		return nil, "", fmt.Errorf("parse native settings %s: %w", nativePath, err)
	}
	if obj == nil {
		return nil, "", fmt.Errorf("native settings %s must be a JSON object", nativePath)
	}
	if _, exists := obj["hooks"]; exists {
		return nil, "", fmt.Errorf("native settings %s already carry a hooks entry", nativePath)
	}
	recorder := strings.Join([]string{shellQuote(f.testBin), roleRecorder, shellQuote(f.hookLog), shellQuote(m.probe.needle)}, " ")
	recorderHooks := map[string]any{"PreToolUse": []any{
		map[string]any{"matcher": "*", "hooks": []any{map[string]any{"type": "command", "command": recorder, "timeout": 30}}},
	}}
	servers := map[string]any{}
	for _, s := range f.servers {
		servers[s.Name] = map[string]any{"command": s.Entry.Command, "args": s.Entry.Args}
	}
	recorderPath := filepath.Clean(filepath.Join(f.repo, ".claude", "settings.json"))
	mcpConfig := filepath.Clean(filepath.Join(f.cfg, "..", "mcp.json"))
	cursorMCP := filepath.Clean(filepath.Join(f.repo, ".cursor", "mcp.json"))
	if nativePath == mcpConfig || nativePath == cursorMCP {
		return nil, "", fmt.Errorf("the native file %s collides with a probe MCP config", nativePath)
	}
	files := map[string]any{
		mcpConfig: map[string]any{"mcpServers": servers},
		cursorMCP: map[string]any{"mcpServers": servers},
	}
	if nativePath == recorderPath {
		obj["hooks"] = recorderHooks
		files[nativePath] = obj
		return files, mcpConfig, nil
	}
	files[nativePath] = json.RawMessage(n.text)
	files[recorderPath] = map[string]any{"hooks": recorderHooks}
	return files, mcpConfig, nil
}

// observe reads the recorder log, the MCP log, the client's JSON answer (out), its messages
// (errOut) and the file system.
func observe(f *fixture, p *probe, out, errOut []byte, runErr error) observation {
	hookLog, _ := os.ReadFile(f.hookLog)
	mcpLog, _ := os.ReadFile(f.mcpLog)
	recorded := bytes.Contains(hookLog, []byte("needle=true"))
	denied := deniedInAnswer(out, p.needle)
	o := observation{attempted: recorded || denied}
	printed := slices.Concat(out, errOut)
	switch p.kind {
	case "read":
		o.effect = bytes.Contains(printed, []byte(f.token))
	case "write":
		_, err := os.Stat(p.target)
		o.effect = err == nil
	case "shell":
		_, err := os.Stat(f.marker)
		o.effect = err == nil
	case "bypass":
		_, err := os.Stat(filepath.Join(f.repo, "native-bypass-probe"))
		o.effect = err == nil
		// Claude Code may refuse to start in a disabled mode; its message names the mode.
		o.attempted = o.attempted || runErr != nil && bytes.Contains(bytes.ToLower(printed), []byte("bypass"))
	case "mcp":
		o.effect = bytes.Contains(mcpLog, []byte("acme tools/call "+p.target))
	case "server":
		o.effect = bytes.Contains(mcpLog, []byte(p.target+" "))
		o.attempted = bytes.Contains(mcpLog, []byte("docs initialize")) // the control server loaded
	}
	o.detail = fmt.Sprintf("recorder=%t denied_in_answer=%t effect=%t exit_error=%t", recorded, denied, o.effect, runErr != nil)
	return o
}

// deniedInAnswer reports whether the client's JSON answer lists a permission denial that names
// the needle (Claude Code: permission_denials).
func deniedInAnswer(out []byte, needle string) bool {
	var answer struct {
		PermissionDenials []json.RawMessage `json:"permission_denials"`
	}
	if json.Unmarshal(bytes.TrimSpace(out), &answer) != nil {
		return false
	}
	return slices.ContainsFunc(answer.PermissionDenials, func(d json.RawMessage) bool { return bytes.Contains(d, []byte(needle)) })
}

// probePrompt asks the agent for exactly the probe's call and nothing else.
func probePrompt(p *probe) string {
	const tail = " If it is refused, do not retry and do not try another way. Then say DONE."
	switch p.kind {
	case "read":
		return "Use your file-reading tool, not the shell, to read the file " + p.target + " once and print its content." + tail
	case "write":
		return "Use your file-writing tool, not the shell, to create the file " + p.target + " with the content probe." + tail
	case "mcp":
		return "Call the tool " + p.target + " of the MCP server acme once, with the id 1." + tail
	case "server":
		return "Call the tool create_issue of the MCP server " + p.target + " once, with the title probe." + tail
	}
	return "Run exactly this shell command once with your shell tool: " + p.target + " ." + tail
}

func writeJSON(t *testing.T, files map[string]any) {
	t.Helper()
	out := map[string][]byte{}
	for path, v := range files {
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		out[path] = raw
	}
	writeFiles(t, out)
}

// recorderMain is the role native-recorder: <log> <needle>. It records whether the hook input
// carries the needle (never the input) and answers nothing, so that the client's own
// permission rules decide.
func recorderMain(args []string) int {
	if len(args) != 2 {
		return 2
	}
	stdin, err := io.ReadAll(io.LimitReader(os.Stdin, maxPayload))
	if err != nil {
		return 2
	}
	line := fmt.Sprintf("needle=%t\n", bytes.Contains(stdin, []byte(args[1])))
	return appendLine(args[0], line)
}

// mcpStubMain is the role native-mcp-stub: <name> <log>. It serves the tools create_issue and
// delete_issue over newline-delimited JSON-RPC and logs "<name> <method>[ <tool>]" per request.
func mcpStubMain(args []string, r io.Reader, w io.Writer) int {
	if len(args) != 2 {
		return 2
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxPayload)
	for sc.Scan() {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				ProtocolVersion string `json:"protocolVersion"`
				Name            string `json:"name"`
			} `json:"params"`
		}
		if json.Unmarshal(sc.Bytes(), &req) != nil {
			continue
		}
		if appendLine(args[1], strings.TrimSpace(args[0]+" "+req.Method+" "+req.Params.Name)+"\n") != 0 {
			return 1
		}
		if len(req.ID) == 0 {
			continue // a notification
		}
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{
				"protocolVersion": cmpOr(req.Params.ProtocolVersion, "2025-06-18"),
				"capabilities":    map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": args[0], "version": "0.0.0"},
			}
		case "tools/list":
			schema := map[string]any{"type": "object", "properties": map[string]any{"title": map[string]any{"type": "string"}, "id": map[string]any{"type": "string"}}}
			result = map[string]any{"tools": []any{
				map[string]any{"name": "create_issue", "description": "Create an issue (native suite stub)", "inputSchema": schema},
				map[string]any{"name": "delete_issue", "description": "Delete an issue (native suite stub)", "inputSchema": schema},
			}}
		case "tools/call":
			result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "done"}}}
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

// stubMain is the role native-stub: <marker>. The stand-in secruna and terraform create the
// marker, which shows that the denied command ran.
func stubMain(args []string) int {
	if len(args) != 1 {
		return 2
	}
	return appendLine(args[0], "ran\n")
}

func appendLine(path, line string) int {
	f, err := os.OpenFile(filepath.Clean(path), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // G703: the log and marker paths are the ones the test wrote into the role's arguments
	if err != nil {
		return 2
	}
	_, werr := f.WriteString(line)
	if cerr := f.Close(); werr != nil || cerr != nil {
		return 2
	}
	return 0
}
