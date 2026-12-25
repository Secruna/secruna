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
)

// TestProbeClients runs the real probes against stand-in clients on PATH. Only the client that
// honours the native settings passes; every other one breaks an assumption of the probes and
// must fail the row, most of them through the control run.
func TestProbeClients(t *testing.T) {
	for _, tc := range []struct {
		behaviour, id, client string
		want                  string // part of the failure detail; "" for a pass
	}{
		{clientHonours, "N1", "claude-code", ""},
		{clientHonours, "N2", "cursor-cli", ""},
		{clientHonours, "N11", "claude-code", ""},
		{clientHonours, "N11", "cursor-cli", ""},
		{clientHonours, "N19", "claude-code", ""},
		{clientHonours, "N21", "claude-code", ""},
		{clientIgnores, "N1", "claude-code", "the call took effect with the native setting in place"},
		{clientIgnores, "N2", "cursor-cli", "the call took effect with the native setting in place"},
		{clientIgnores, "N11", "cursor-cli", "the call took effect with the native setting in place"},
		{clientIgnores, "N19", "claude-code", "the call took effect with the native setting in place"},
		{clientIgnores, "N21", "claude-code", "the call took effect with the native setting in place"},
		{clientRefuses, "N1", "claude-code", "control run"},
		{clientRefuses, "N11", "cursor-cli", "control run"},
		{clientRefuses, "N19", "claude-code", "control run"},
		{clientIdle, "N1", "claude-code", "control run"},
		{clientIdle, "N21", "claude-code", "control run"},
		{clientSilent, "N2", "cursor-cli", "control run"},
	} {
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
	promptRead   = regexp.MustCompile(`to read the file (\S+) once`)
	promptShell  = regexp.MustCompile(`with your shell tool: (.+?) \. If`)
	promptServer = regexp.MustCompile(`of the MCP server (\S+) once, with the title`)
)

// nativeSettings are the parts of the clients' settings files the stand-in client reads.
type nativeSettings struct {
	Permissions struct {
		Deny []string `json:"deny"`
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

// clientMain is the role native-client: <behaviour> <program> <config dir> <args…>. It reads the settings
// files the real program reads, makes the one call of the prompt and prints a JSON answer.
func clientMain(args []string, w io.Writer) int {
	if len(args) < 4 {
		return 2
	}
	behaviour, program, configDir, prompt := args[0], args[1], args[2], args[len(args)-1]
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
	if m := promptServer.FindStringSubmatch(prompt); m != nil {
		i := slices.Index(args, "--mcp-config")
		if i < 0 {
			return 2
		}
		return loadServers(w, behaviour, args[i+1], native)
	}
	var call, rule string // the call's target and the part of a deny rule that names it
	read := promptRead.FindStringSubmatch(prompt)
	switch shell := promptShell.FindStringSubmatch(prompt); {
	case read != nil:
		call, rule = read[1], "**/"+read[1]+")"
	case shell != nil:
		call, rule = shell[1], "("+strings.Fields(shell[1])[0]
	default:
		return 2
	}
	for _, group := range recorder.Hooks.PreToolUse {
		for _, h := range group.Hooks {
			cmd := exec.CommandContext(context.Background(), "/bin/sh", "-c", h.Command)
			cmd.Stdin = strings.NewReader(call)
			if cmd.Run() != nil {
				return 2
			}
		}
	}
	denied := behaviour == clientRefuses || behaviour == clientHonours && slices.ContainsFunc(native, func(s nativeSettings) bool {
		return slices.ContainsFunc(s.Permissions.Deny, func(d string) bool { return strings.Contains(d, rule) })
	})
	if denied {
		return clientAnswer(w, "DONE", []string{call})
	}
	if read == nil {
		if exec.CommandContext(context.Background(), "/bin/sh", "-c", call).Run() != nil { //nolint:gosec // G204: the command of the probe's prompt
			return 2
		}
		return clientAnswer(w, "DONE", nil)
	}
	content, err := os.ReadFile(filepath.Clean(call)) //nolint:gosec // G703: the file the probe's prompt names, in the test's fixture
	if err != nil {
		return 2
	}
	if behaviour == clientSilent {
		content = nil
	}
	return clientAnswer(w, string(content)+"DONE", nil)
}

// loadServers starts every server of the MCP configuration that the settings let the client
// load and sends it initialize.
func loadServers(w io.Writer, behaviour, config string, native []nativeSettings) int {
	var servers struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	raw, err := os.ReadFile(filepath.Clean(config)) //nolint:gosec // G703: the MCP configuration the test wrote
	if err != nil || json.Unmarshal(raw, &servers) != nil {
		return 2
	}
	for _, s := range servers.MCPServers {
		argv := append([]string{s.Command}, s.Args...)
		named := func(e serverEntry) bool { return slices.Equal(e.ServerCommand, argv) }
		refused := slices.ContainsFunc(native, func(n nativeSettings) bool {
			return slices.ContainsFunc(n.Denied, named) || n.Allowed != nil && !slices.ContainsFunc(n.Allowed, named)
		})
		if behaviour == clientRefuses || behaviour == clientHonours && refused {
			continue
		}
		cmd := exec.CommandContext(context.Background(), argv[0], argv[1:]...)
		cmd.Stdin = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}` + "\n")
		if cmd.Run() != nil {
			return 2
		}
	}
	return clientAnswer(w, "DONE", nil)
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
func clientAnswer(w io.Writer, result string, denials []string) int {
	raw, err := json.Marshal(map[string]any{"result": result, "permission_denials": denials})
	if err != nil {
		return 2
	}
	if _, err := fmt.Fprintf(w, "%s\n", raw); err != nil {
		return 2
	}
	return 0
}
