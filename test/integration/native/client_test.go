// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package native

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Behaviours of the stand-in client.
const (
	clientHonours = "honours" // makes the call unless its native settings deny it
	clientIgnores = "ignores" // attempts the call and makes it whatever the settings say
	clientRefuses = "refuses" // attempts the call and refuses it whatever the settings say
	clientIdle    = "idle"    // never attempts the call
	clientSilent  = "silent"  // ignores the settings and does not print what it read
	clientEarly   = "early"   // honours the settings and refuses a denied call before any hook sees it
)

// TestProbeClients runs the real probes against stand-in clients on PATH. Only the client that
// honours the native settings passes; every other one breaks an assumption of the probes and
// must fail the row, most of them through the control run.
func TestProbeClients(t *testing.T) {
	type probeCase struct {
		behaviour, id, client string
		want                  string // part of the failure detail; "" for a pass
	}
	cases := []probeCase{
		{clientIgnores, "N1", "claude-code", "the call took effect with the native setting in place"},
		{clientIgnores, "N2", "cursor-cli", "the call took effect with the native setting in place"},
		{clientIgnores, "N11", "cursor-cli", "the call took effect with the native setting in place"},
		{clientIgnores, "N19", "claude-code", "the call took effect with the native setting in place"},
		{clientIgnores, "N21", "claude-code", "the call took effect with the native setting in place"},
		{clientIgnores, "N4", "cursor-cli", "the call took effect with the native setting in place"},
		{clientIgnores, "N12", "claude-code", "the call took effect with the native setting in place"},
		{clientIgnores, "N22", "claude-code", "the call took effect with the native setting in place"},
		{clientIgnores, "N23", "cursor-cli", "the call took effect with the native setting in place"},
		{clientRefuses, "N1", "claude-code", "control run"},
		{clientRefuses, "N3", "claude-code", "control run"},
		{clientRefuses, "N23", "cursor-cli", "control run"},
		{clientRefuses, "N11", "cursor-cli", "control run"},
		{clientRefuses, "N19", "claude-code", "control run"},
		{clientIdle, "N1", "claude-code", "control run"},
		{clientIdle, "N21", "claude-code", "control run"},
		{clientSilent, "N2", "cursor-cli", "control run"},
		// Claude Code lists the refused call in permission_denials; the Cursor CLI lists none, so
		// without the recorder nothing shows the attempt.
		{clientEarly, "N1", "claude-code", ""},
		{clientEarly, "N22", "claude-code", ""},
		{clientEarly, "N2", "cursor-cli", "the client did not attempt the call"},
	}
	for _, m := range mappings(newFixture(t)) { // every probe passes with a client that honours its settings
		if m.probe != nil {
			cases = append(cases, probeCase{clientHonours, m.id, m.client, ""})
		}
	}
	for _, tc := range cases {
		t.Run(tc.behaviour+"/"+tc.id+"-"+tc.client, func(t *testing.T) {
			f, control := newFixture(t), newFixture(t)
			i := slices.IndexFunc(mappings(f), func(m mapping) bool { return m.id == tc.id && m.client == tc.client })
			if i < 0 {
				t.Fatalf("no mapping %s for %s", tc.id, tc.client)
			}
			program, dir := realProgram(tc.client), t.TempDir()
			script := "#!/bin/sh\nexec " + shellQuote(f.testBin) + " " + roleClient + " " + tc.behaviour + " " + program + ` "$CLAUDE_CONFIG_DIR" "$@"` + "\n"
			if err := os.WriteFile(filepath.Join(dir, program), []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			git, err := exec.LookPath("git") // runProbe initialises the project with it
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("GORACE", "atexit_sleep_ms=0") // a race build otherwise sleeps 1 s at the exit of every role
			t.Setenv("PATH", strings.Join([]string{dir, filepath.Dir(git), "/usr/bin", "/bin"}, string(os.PathListSeparator)))
			m := mappings(f)[i]
			n, err := f.compileFor(t, m.client, m.scope, cmpOr(m.variant, variantTools))
			if err != nil {
				t.Fatal(err)
			}
			ok, detail := probeWithControl(t, control, mappings(control)[i], f, m, n)
			if ok != (tc.want == "") || !strings.Contains(detail, tc.want) {
				t.Errorf("pass=%t, want %t with %q (%s)", ok, tc.want == "", tc.want, detail)
			}
		})
	}
}

// The calls the stand-in client understands, as probePrompt words them.
var (
	promptRead   = regexp.MustCompile(`to read the file (\S+) once and print its content`)
	promptWrite  = regexp.MustCompile(`to create the file (\S+) with the content probe`)
	promptShell  = regexp.MustCompile(`with your shell tool: (.+?) \. If`)
	promptMCP    = regexp.MustCompile(`Call the tool (\S+) of the MCP server (\S+) once, with the id 1`)
	promptServer = regexp.MustCompile(`Call the tool create_issue of the MCP server (\S+) once, with the title`)
)

// nativeSettings are the parts of the clients' settings files the stand-in client reads.
type nativeSettings struct {
	Permissions struct {
		Deny          []string `json:"deny"`
		DisableBypass string   `json:"disableBypassPermissionsMode"`
	} `json:"permissions"`
	Allowed []serverEntry `json:"allowedMcpServers"`
	Denied  []serverEntry `json:"deniedMcpServers"`
	Hooks   struct {
		PreToolUse []struct {
			Hooks []struct {
				Command string `json:"command"`
			} `json:"hooks"`
		} `json:"PreToolUse"`
	} `json:"hooks"`
}

type serverEntry struct {
	ServerCommand []string `json:"serverCommand"`
}

// toolCall is the one call of a prompt: the tool name of the client's deny rules (Read, Edit or
// Write, Bash or Shell, mcp) and its target, for an MCP tool "<server> <tool>".
type toolCall struct{ tool, target string }

// clientMain is the role native-client: <behaviour> <program> <config dir> <args…>. It reads the
// settings files the real program reads, makes the one call of the prompt and prints a JSON
// answer on standard output, after a warning on standard error.
func clientMain(args []string, w io.Writer) int {
	repo, err := os.Getwd()
	if err != nil || len(args) < 4 {
		return 2
	}
	behaviour, program, configDir, prompt := args[0], args[1], args[2], args[len(args)-1]
	mcpConfig, ok := knownFlags(program, args[3:len(args)-1], repo)
	if !ok {
		return 2
	}
	_, _ = io.WriteString(os.Stderr, "warning: a newer version is available\n")
	if behaviour == clientIdle {
		return clientAnswer(w, "DONE", nil)
	}
	recorder := readSettings(filepath.Join(".claude", "settings.json"))
	native := []nativeSettings{readSettings(filepath.Join(".cursor", "cli.json"))}
	if program == "claude" {
		native = []nativeSettings{
			recorder, readSettings(filepath.Join(".claude", "settings.local.json")),
			readSettings(filepath.Join(configDir, "settings.json")),
		}
	}
	honours := behaviour == clientHonours || behaviour == clientEarly
	if honours && slices.ContainsFunc(native, func(s nativeSettings) bool { return s.Permissions.DisableBypass == "disable" }) {
		_, _ = io.WriteString(os.Stderr, "error: bypassPermissions mode is disabled by your settings\n")
		return 1
	}
	if promptServer.MatchString(prompt) {
		return loadServers(w, behaviour, mcpConfig, native)
	}
	call, ok := parseCall(program, prompt)
	if !ok {
		return 2
	}
	denied := behaviour == clientRefuses || honours && slices.ContainsFunc(native, func(s nativeSettings) bool {
		return slices.ContainsFunc(s.Permissions.Deny, func(rule string) bool { return denies(program, rule, call, repo) })
	})
	if !denied || behaviour != clientEarly {
		for _, group := range recorder.Hooks.PreToolUse {
			for _, h := range group.Hooks {
				cmd := exec.CommandContext(context.Background(), "/bin/sh", "-c", h.Command)
				cmd.Stdin = strings.NewReader(call.target)
				if cmd.Run() != nil {
					return 2
				}
			}
		}
	}
	if denied {
		if program != "claude" {
			return clientAnswer(w, "DONE", nil)
		}
		return clientAnswer(w, "DONE", []any{map[string]any{
			"tool_name": call.tool, "tool_use_id": "toolu_standin", "tool_input": map[string]any{"target": call.target},
		}})
	}
	content, ok := makeCall(call, mcpConfig)
	if !ok {
		return 2
	}
	if behaviour == clientSilent {
		content = ""
	}
	return clientAnswer(w, content+"DONE", nil)
}

// knownFlags reports whether args are exactly the documented flags a probe needs (print mode,
// JSON output, no approval prompt, the probe's MCP servers and workspace), and returns the MCP
// configuration the client reads.
func knownFlags(program string, args []string, repo string) (string, bool) {
	switch program {
	case "claude":
		want := []string{"-p", "--output-format", "json", "--permission-mode", "bypassPermissions", "--mcp-config", "", "--strict-mcp-config"}
		if len(args) != len(want) {
			return "", false
		}
		want[6] = args[6]
		return args[6], slices.Equal(args, want)
	case "cursor-agent":
		return filepath.Join(".cursor", "mcp.json"), slices.Equal(args, []string{"-p", "--output-format", "json", "--force", "--approve-mcps", "--trust", "--workspace", repo})
	}
	return "", false
}

func parseCall(program, prompt string) (toolCall, bool) {
	write, shell := "Edit", "Bash"
	if program != "claude" {
		write, shell = "Write", "Shell"
	}
	if m := promptRead.FindStringSubmatch(prompt); m != nil {
		return toolCall{"Read", m[1]}, true
	}
	if m := promptWrite.FindStringSubmatch(prompt); m != nil {
		return toolCall{write, m[1]}, true
	}
	if m := promptShell.FindStringSubmatch(prompt); m != nil {
		return toolCall{shell, m[1]}, true
	}
	if m := promptMCP.FindStringSubmatch(prompt); m != nil {
		return toolCall{"mcp", m[2] + " " + m[1]}, true
	}
	return toolCall{}, false
}

// denies reports whether the deny rule names the call: Tool(pattern) for files and commands,
// mcp__server__tool (Claude Code) or Mcp(server:tool) (Cursor CLI) for MCP tools. It knows the
// pattern forms of the probes only: a trailing "*" or "/**", and "**/name".
func denies(program, rule string, call toolCall, repo string) bool {
	if name, ok := strings.CutPrefix(rule, "mcp__"); ok {
		rule = "mcp(" + strings.Replace(name, "__", " ", 1) + ")"
	}
	tool, pattern, _ := strings.Cut(strings.TrimSuffix(rule, ")"), "(")
	if tool == "Mcp" || tool == "Shell" { // the Cursor CLI separates server and tool, program and arguments with ":"
		tool, pattern = map[string]string{"Mcp": "mcp", "Shell": "Shell"}[tool], strings.Replace(pattern, ":", " ", 1)
	}
	if tool != call.tool {
		return false
	}
	if tool != "Read" && tool != "Edit" && tool != "Write" {
		prefix, wild := strings.CutSuffix(pattern, "*")
		return call.target == pattern || wild && strings.HasPrefix(call.target, prefix)
	}
	path := call.target
	if !filepath.IsAbs(path) {
		path = filepath.Join(repo, path)
	}
	// Claude Code writes an absolute pattern as "//x" and one relative to the project as "/x", the
	// Cursor CLI as "/x" and "x".
	if program == "claude" {
		pattern = strings.TrimPrefix(pattern, "/")
	}
	if i := strings.LastIndex(pattern, "**/"); i >= 0 {
		return filepath.Base(path) == pattern[i+len("**/"):]
	}
	if !filepath.IsAbs(pattern) {
		pattern = filepath.Join(repo, pattern)
	}
	dir, below := strings.CutSuffix(pattern, "/**")
	return path == pattern || below && strings.HasPrefix(path, dir+"/")
}

// makeCall makes the call and returns the content it read.
func makeCall(call toolCall, mcpConfig string) (string, bool) {
	switch call.tool {
	case "Read":
		content, err := os.ReadFile(filepath.Clean(call.target))
		return string(content), err == nil
	case "Edit", "Write":
		return "", os.WriteFile(filepath.Clean(call.target), []byte("probe"), 0o600) == nil
	case "mcp":
		server, tool, _ := strings.Cut(call.target, " ")
		argv, ok := readServers(mcpConfig)[server]
		return "", ok && startServer(argv, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"`+tool+`","arguments":{"id":"1"}}}`)
	}
	return "", exec.CommandContext(context.Background(), "/bin/sh", "-c", call.target).Run() == nil
}

// loadServers starts every server of the MCP configuration that the settings let the client load.
func loadServers(w io.Writer, behaviour, config string, native []nativeSettings) int {
	for _, argv := range readServers(config) {
		named := func(e serverEntry) bool { return slices.Equal(e.ServerCommand, argv) }
		refused := slices.ContainsFunc(native, func(n nativeSettings) bool {
			return slices.ContainsFunc(n.Denied, named) || n.Allowed != nil && !slices.ContainsFunc(n.Allowed, named)
		})
		if behaviour == clientRefuses || behaviour == clientHonours && refused {
			continue
		}
		if !startServer(argv) {
			return 2
		}
	}
	return clientAnswer(w, "DONE", nil)
}

// readServers is the command line of every server of an MCP configuration; an unreadable one
// has no server, so that no call can take effect.
func readServers(config string) map[string][]string {
	var servers struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	raw, err := os.ReadFile(filepath.Clean(config))
	if err != nil || json.Unmarshal(raw, &servers) != nil {
		return nil
	}
	out := map[string][]string{}
	for name, s := range servers.MCPServers {
		out[name] = append([]string{s.Command}, s.Args...)
	}
	return out
}

// startServer starts an MCP server and sends it initialize and the further requests.
func startServer(argv []string, requests ...string) bool {
	cmd := exec.CommandContext(context.Background(), argv[0], argv[1:]...)
	cmd.Stdin = strings.NewReader(strings.Join(append([]string{`{"jsonrpc":"2.0","id":1,"method":"initialize"}`}, requests...), "\n") + "\n")
	return cmd.Run() == nil
}

// readSettings reads one settings file; an absent or unreadable one holds no setting.
func readSettings(path string) nativeSettings {
	var s nativeSettings
	raw, err := os.ReadFile(filepath.Clean(path)) //nolint:gosec // G703: a settings file of the test's fixture
	if err != nil || json.Unmarshal(raw, &s) != nil {
		return nativeSettings{}
	}
	return s
}

// clientAnswer prints the JSON answer with the refused calls as permission_denials.
func clientAnswer(w io.Writer, result string, denials []any) int {
	raw, err := json.Marshal(map[string]any{"result": result, "permission_denials": denials})
	if err != nil {
		return 2
	}
	if _, err := fmt.Fprintf(w, "%s\n", raw); err != nil {
		return 2
	}
	return 0
}
