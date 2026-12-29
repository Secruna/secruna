// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/pkg/schema"
)

// userReport is the part of secruna.scan/v1 that the user-scope test reads.
type userReport struct {
	Run struct {
		Complete bool `json:"complete"`
	} `json:"run"`
	Findings  []userFinding `json:"findings"`
	Inventory struct {
		Clients []struct {
			ConfigFiles []string `json:"config_files"`
		} `json:"clients"`
		MCPServers []struct {
			ConfigPath string `json:"config_path"`
		} `json:"mcp_servers"`
		ConfigRoots []configRoot `json:"config_roots"`
	} `json:"inventory"`
	Diagnostics []schema.Diagnostic `json:"diagnostics"`
}

type userFinding struct {
	RuleID   string `json:"rule_id"`
	Location struct {
		Path string `json:"path"`
	} `json:"location"`
}

type configRoot struct {
	Variable string `json:"variable"`
	Active   bool   `json:"active"`
}

// relocation moves parts of the home below moved/ and names the variable that
// points there. A moved path keeps its place below the new root.
type relocation struct {
	variable string
	from     string   // the default root, relative to the home
	only     []string // the entries that move; nil moves the whole root
}

// relocations are the variables of scan-engine §2.4 that apply on macOS and
// Linux. CURSOR_CONFIG_DIR moves cli-config.json only.
func relocations() []relocation {
	return []relocation{
		{"CLAUDE_CONFIG_DIR", ".claude", nil},
		{"CODEX_HOME", ".codex", nil},
		{"COPILOT_HOME", ".copilot", nil},
		{"CURSOR_CONFIG_DIR", ".cursor", []string{"cli-config.json"}},
		{"XDG_CONFIG_HOME", ".config", nil},
		{"ZDOTDIR", "", []string{".zshrc", ".zprofile"}},
	}
}

// withoutClock runs f on a fake clock, which stands still while any goroutine
// works, and fails when time passes all the same. The scan bounds each file
// and each detector by wall time; on the real clock a busy machine uses these
// bounds up and small files are reported as parse_timeout.
func withoutClock(t *testing.T, f func(t *testing.T)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		f(t)
		if d := time.Since(start); d != 0 {
			t.Fatalf("%s of clock time passed: the result depends on the speed of the machine", d)
		}
	})
}

// scanHome scans home at user scope with only the variables of moved set.
func scanHome(t *testing.T, home string, moved []relocation) userReport {
	t.Helper()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", "")
	for _, r := range relocations() {
		t.Setenv(r.variable, "")
	}
	for _, r := range moved {
		t.Setenv(r.variable, filepath.Join(home, "moved", r.variable))
	}
	var stdout, stderr bytes.Buffer
	args := []string{"scan", "--scope", "user", "--format", "json", "--deterministic", "--fail-on", "none", "--quiet"}
	withoutClock(t, func(t *testing.T) {
		if code := cli.Run(t.Context(), args, &stdout, &stderr, cli.Build{Version: "0.0.0"}); code != cli.ExitOK {
			t.Fatalf("secruna scan: code=%d stderr=%s", code, stderr.String())
		}
	})
	var rep userReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if !rep.Run.Complete {
		t.Fatal("the scan is not complete")
	}
	return rep
}

// homePath maps a reported path back to its default place in the home, so that
// relocated reports compare with the default one. A path outside the home (a
// policy file of the host) gives "".
func homePath(p string) string {
	if p == "$CLAUDE_CONFIG_DIR/.claude.json" {
		return ".claude.json"
	}
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		return rest
	}
	for _, r := range relocations() {
		if rest, ok := strings.CutPrefix(p, "$"+r.variable+"/"); ok {
			return strings.TrimPrefix(r.from+"/"+rest, "/")
		}
	}
	return ""
}

// summary is what a report says about the home, by default path.
type summary struct {
	Files    []string
	Servers  map[string]int
	Findings map[string]int
}

func summarise(rep userReport) summary {
	s := summary{Servers: map[string]int{}, Findings: map[string]int{}}
	for _, c := range rep.Inventory.Clients {
		for _, p := range c.ConfigFiles {
			if p = homePath(p); p != "" {
				s.Files = append(s.Files, p)
			}
		}
	}
	slices.Sort(s.Files)
	s.Files = slices.Compact(s.Files)
	for _, m := range rep.Inventory.MCPServers {
		if p := homePath(m.ConfigPath); p != "" {
			s.Servers[p]++
		}
	}
	for _, f := range rep.Findings {
		if p := homePath(f.Location.Path); p != "" {
			s.Findings[p+" "+f.RuleID]++
		}
	}
	return s
}

// TestUserScan: the client files carry servers and permissions that the
// scan reads, and moving a configuration root by its
// environment variable, with some or all of the others, changes no result.
func TestUserScan(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Log("not assessed on Windows: only APPDATA moves a user root there")
		return
	}
	home := filepath.Join(t.TempDir(), "bench-user")
	if err := generate(t.Context(), home, 1); err != nil {
		t.Fatal(err)
	}
	// A small state file stands in for the one of 2 MiB, which would make each
	// of the scans below slow in an instrumented run;
	// TestBenchhome checks the content of the large one.
	state := []byte(`{"projects":{"/bench/acme":{"mcpServers":{"acme":{"command":"npx","args":["-y","@acme/server@1.0.0"]}}}}}`)
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), state, 0o600); err != nil {
		t.Fatal(err)
	}
	rep := scanHome(t, home, nil)
	if len(rep.Diagnostics) != 0 {
		t.Fatalf("%d diagnostics, first: %+v", len(rep.Diagnostics), rep.Diagnostics[0])
	}
	want := summarise(rep)

	app := ".config"
	servers := map[string]int{".claude.json": 1}
	if runtime.GOOS == "darwin" {
		app = "Library/Application Support"
		servers[app+"/Claude/claude_desktop_config.json"] = clientServers
	}
	for _, p := range []string{
		".claude/plugins/.mcp.json", ".cursor/mcp.json", ".codex/config.toml", ".codex/acme.config.toml",
		".copilot/mcp-config.json", ".gemini/settings.json", ".codeium/windsurf/mcp_config.json", ".aws/amazonq/mcp.json",
		app + "/Code/User/mcp.json", app + "/Code/User/profiles/acme/mcp.json",
		app + "/Code - Insiders/User/mcp.json", app + "/Code - Insiders/User/profiles/acme/mcp.json",
	} {
		servers[p] = clientServers
	}
	if diff := cmp.Diff(servers, want.Servers); diff != "" {
		t.Fatalf("servers by file (-want +got):\n%s", diff)
	}
	// One broad shell rule per permission file, and the plugin's own hook.
	findings := map[string]int{
		".claude/settings.json SCN-105": 1, ".cursor/cli-config.json SCN-202": 1,
		".claude/plugins/hooks/hooks.json SCN-108": 1,
	}
	if diff := cmp.Diff(findings, want.Findings); diff != "" {
		t.Fatalf("findings by file (-want +got):\n%s", diff)
	}

	all := relocations()
	for _, tc := range []struct {
		name  string
		moved []relocation
	}{
		{"claude, copilot and xdg", []relocation{all[0], all[2], all[4]}},
		{"codex, cursor and zsh", []relocation{all[1], all[3], all[5]}},
		{"all", all},
	} {
		t.Run(tc.name, func(t *testing.T) {
			moved := tc.moved
			move(t, home, moved, false)
			defer move(t, home, moved, true)
			rep := scanHome(t, home, moved)
			if len(rep.Diagnostics) != 0 {
				t.Fatalf("%d diagnostics, first: %+v", len(rep.Diagnostics), rep.Diagnostics[0])
			}
			for _, r := range moved {
				if !slices.ContainsFunc(rep.Inventory.ConfigRoots, func(c configRoot) bool { return c.Variable == r.variable && c.Active }) {
					t.Errorf("%s is not an active configuration root", r.variable)
				}
			}
			want := want
			if slices.ContainsFunc(moved, func(r relocation) bool { return r.variable == "XDG_CONFIG_HOME" }) {
				// The Cursor CLI directory below the variable is a further root.
				const extra = ".config/cursor/cli-config.json"
				want.Files = append(slices.Clone(want.Files), extra)
				slices.Sort(want.Files)
				want.Findings = maps.Clone(want.Findings)
				want.Findings[extra+" SCN-202"] = 1
			}
			if diff := cmp.Diff(want, summarise(rep)); diff != "" {
				t.Errorf("relocated scan (-default +relocated):\n%s", diff)
			}
		})
	}
}

// TestHookFiles: every hook file has the shape of its client, so that the
// scan's hook model reads all of its hooks. The report does not list hooks.
func TestHookFiles(t *testing.T) {
	for p, client := range map[string]string{
		".claude/settings.json": "claude-code", ".claude/plugins/hooks/hooks.json": "claude-code",
		".cursor/hooks.json": "cursor", ".cursor/managed/team_acme/hooks/acme.json": "cursor",
		".codex/hooks.json": "codex", ".copilot/hooks/acme.json": "copilot",
	} {
		data, err := content(p, 1)
		if err != nil {
			t.Fatal(err)
		}
		var got parse.Produced
		withoutClock(t, func(t *testing.T) {
			got = parse.ModelHooks(t.Context(), parse.UnitInput{ID: "user", Kind: "user", Files: []parse.FileInput{
				{Path: "~/" + p, Client: client, Scope: model.ScopeUser, Format: "json", Settings: true, Data: data},
			}})
		})
		want := clientHooks
		if strings.HasPrefix(p, ".claude/plugins/") {
			want = 1
		}
		if len(got.Nodes) != want || len(got.Diagnostics) != 0 {
			t.Errorf("%s: %d hooks, want %d; diagnostics %+v", p, len(got.Nodes), want, got.Diagnostics)
		}
		for _, n := range got.Nodes {
			line, _ := n.Root().Get("command_line")
			if s, ok := line.Str(); !ok || !strings.HasPrefix(s, "~/bin/acme-check-") {
				t.Errorf("%s: a hook without its command", p)
			}
		}
	}
}

// move applies the relocations to home, or takes them back.
func move(t *testing.T, home string, moved []relocation, back bool) {
	t.Helper()
	rename := func(from, to string) {
		if back {
			from, to = to, from
		}
		if err := os.MkdirAll(filepath.Dir(to), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(from, to); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range moved {
		from, to := filepath.Join(home, r.from), filepath.Join(home, "moved", r.variable)
		state := filepath.Join(home, ".claude.json")
		if r.variable == "CLAUDE_CONFIG_DIR" && back {
			rename(state, filepath.Join(to, ".claude.json"))
		}
		if r.only == nil {
			rename(from, to)
		}
		for _, name := range r.only {
			rename(filepath.Join(from, name), filepath.Join(to, name))
		}
		if r.variable == "CLAUDE_CONFIG_DIR" && !back {
			rename(state, filepath.Join(to, ".claude.json"))
		}
	}
}
