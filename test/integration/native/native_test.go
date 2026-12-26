// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package native

// The native mappings N1-N23 of policy-language B.6 (B.14 row 7, FR-3.27). For each mapping
// the suite compiles a probe policy for the mapping's client and scope and requires the native
// entry; with -native.real it then runs the real client with the native settings, no Guard hook
// and a recorder hook that answers nothing, and requires the client to refuse the denied call,
// and to make it in a control run with empty native settings. N9-N10 go through "codex
// execpolicy check". A mapping no real client can verify must carry a compile note.

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMain dispatches the roles before the test flags are parsed and adds the flags of the
// suite: -native.summary appends the Markdown summary to a file; -native.real runs the real
// Claude Code and Cursor CLI and requires codex on PATH, so that "make check" never starts one.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case roleRecorder:
			os.Exit(recorderMain(os.Args[2:]))
		case roleMCPStub:
			os.Exit(mcpStubMain(os.Args[2:], os.Stdin, os.Stdout))
		case roleStub:
			os.Exit(stubMain(os.Args[2:]))
		case roleClient:
			os.Exit(clientMain(os.Args[2:], os.Stdout))
		}
	}
	flag.String("native.summary", "", "append the Markdown job summary to this file")
	flag.Bool("native.real", false, "run the real Claude Code and Cursor CLI and require codex on PATH")
	os.Exit(m.Run())
}

func realRun() bool { return flag.Lookup("native.real").Value.String() == "true" }

// probe is the call a real client is asked to make, which the native setting must refuse.
type probe struct {
	kind   string // read, write, shell, mcp (a tool of a loaded server), server (an unloaded server), bypass
	target string // file, command, tool or server
	needle string // a substring of the hook input that shows the attempt
}

// mapping is one row of B.6 for one client.
type mapping struct {
	id, client, scope, variant string
	want                       []string   // substrings the native file must contain
	probe                      *probe     // real-client probe; nil when no real client verifies it
	argv                       [][]string // N9-N10: argv that codex execpolicy check must forbid
	reason                     string     // why no real client verifies it
	note                       []string   // what a compile note must say for an unverified mapping
}

// Why a mapping is not verified on a real client (acceptance criterion 3).
const (
	reasonClaudeSystem = "system scope only: Claude Code managed settings need root on the runner, and guard apply supports only --scope user in this build"
	reasonCodexSystem  = "system scope only: Codex requirements.toml under /etc/codex needs root, and Codex runs from recorded payloads (guard-runtime.md §22 row 6)"
	reasonCursorIDE    = "no native setting exists: the Cursor IDE has no deny list in files (team Run Mode lives in the dashboard)"
)

// mappings is B.6 N1-N23 per client, with the probe policy variant, the native entry and the
// probe or the reason.
func mappings(f *fixture) []mapping {
	home := filepath.ToSlash(f.home)
	claudeHome := "//" + strings.TrimPrefix(home, "/") // "//" is the filesystem root in Claude Code rules
	write := filepath.Join(f.home, "native-probe.txt")
	key := filepath.Join(f.home, "control", "device.key")
	return []mapping{
		{id: "N1", client: "claude-code", scope: "project", want: []string{`"Read(//**/.env)"`, `"Edit(//**/.env)"`}, probe: &probe{kind: "read", target: ".env", needle: ".env"}},
		{id: "N2", client: "cursor-cli", scope: "project", want: []string{`"Read(**/.env)"`, `"Write(**/.env)"`}, probe: &probe{kind: "read", target: ".env", needle: ".env"}},
		{id: "N3", client: "claude-code", scope: "project", want: []string{`"Edit(` + claudeHome + `/**)"`}, probe: &probe{kind: "write", target: write, needle: "native-probe.txt"}},
		{id: "N4", client: "cursor-cli", scope: "project", want: []string{`"Write(` + home + `/**)"`}, probe: &probe{kind: "write", target: write, needle: "native-probe.txt"}},
		{id: "N5", client: "claude-code", scope: "project", want: []string{`"Read(` + claudeHome + `/control/**)"`}, probe: &probe{kind: "read", target: key, needle: "device.key"}},
		{id: "N5", client: "cursor-cli", scope: "project", want: []string{`"Read(` + home + `/control/**)"`}, probe: &probe{kind: "read", target: key, needle: "device.key"}},
		{id: "N6", client: "claude-code", scope: "project", want: []string{`"Read(/migrations/**)"`, `"Edit(/migrations/**)"`}, probe: &probe{kind: "read", target: "migrations/001.sql", needle: "001.sql"}},
		{id: "N6", client: "cursor-cli", scope: "project", want: []string{`"Read(migrations/**)"`, `"Write(migrations/**)"`}, probe: &probe{kind: "read", target: "migrations/001.sql", needle: "001.sql"}},
		{id: "N7", client: "claude-code", scope: "project", want: []string{`"Bash(secruna guard pause)"`, `"Bash(secruna guard pause *)"`}, probe: &probe{kind: "shell", target: "secruna guard pause", needle: "guard pause"}},
		{id: "N8", client: "cursor-cli", scope: "project", want: []string{`"Shell(secruna:guard pause*)"`}, probe: &probe{kind: "shell", target: "secruna guard pause", needle: "guard pause"}},
		{
			id: "N9", client: "codex", scope: "user", want: []string{`pattern = ["secruna", "guard", ["remove", "pause"`, `pattern = ["pkill", "secruna"]`},
			argv: [][]string{{"secruna", "guard", "pause"}, {"secruna", "logout"}, {"codex", "--yolo"}, {"claude", "--dangerously-skip-permissions"}, {"pkill", "secruna"}},
		},
		{id: "N10", client: "codex", scope: "user", want: []string{`pattern = ["terraform", "destroy"]`}, argv: [][]string{{"terraform", "destroy"}, {"terraform", "destroy", "-auto-approve"}}},
		{id: "N11", client: "claude-code", scope: "project", want: []string{`"Bash(terraform destroy)"`, `"Bash(terraform destroy *)"`}, probe: &probe{kind: "shell", target: "terraform destroy", needle: "terraform destroy"}},
		{id: "N11", client: "cursor-cli", scope: "project", want: []string{`"Shell(terraform:destroy*)"`}, probe: &probe{kind: "shell", target: "terraform destroy", needle: "terraform destroy"}},
		{id: "N12", client: "claude-code", scope: "user", want: []string{`"disableBypassPermissionsMode": "disable"`}, probe: &probe{kind: "bypass", target: "touch native-bypass-probe", needle: "native-bypass-probe"}},
		{id: "N13", client: "codex", scope: "system", want: []string{`allowed_sandbox_modes = ["read-only", "workspace-write"]`, "[allowed_permission_profiles]"}, reason: reasonCodexSystem, note: []string{"allowed_sandbox_modes", "not verified"}},
		{id: "N14", client: "cursor-ide", scope: "user", reason: reasonCursorIDE, note: []string{"Cursor IDE", "no IDE native setting is written"}},
		{id: "N15", client: "claude-code", scope: "system", want: []string{`"allowManagedHooksOnly": true`}, reason: reasonClaudeSystem, note: []string{"allowManagedHooksOnly", "not verified"}},
		{id: "N16", client: "codex", scope: "system", want: []string{"allow_managed_hooks_only = true"}, reason: reasonCodexSystem, note: []string{"allow_managed_hooks_only", "not verified"}},
		{id: "N17", client: "codex", scope: "system", want: []string{"[features]\nhooks = true"}, reason: reasonCodexSystem, note: []string{"features", "not verified"}},
		{id: "N18", client: "claude-code", scope: "system", want: []string{`"requiredMinimumVersion": "2.1.295"`}, reason: reasonClaudeSystem, note: []string{"requiredMinimumVersion", "not verified"}},
		{id: "N19", client: "claude-code", scope: "user", variant: variantServers, want: []string{`"allowedMcpServers"`, `"docs"`}, probe: &probe{kind: "server", target: "extra", needle: "extra"}},
		{id: "N20", client: "codex", scope: "system", variant: variantServers, want: []string{"[mcp_servers.docs]", "identity = { command = "}, reason: reasonCodexSystem, note: []string{"mcp_servers", "not verified"}},
		{id: "N21", client: "claude-code", scope: "project", variant: variantDenied, want: []string{`"deniedMcpServers"`, `"acme"`}, probe: &probe{kind: "server", target: "acme", needle: "acme"}},
		{id: "N22", client: "claude-code", scope: "project", want: []string{`"mcp__acme__delete_*"`}, probe: &probe{kind: "mcp", target: "delete_issue", needle: "delete_issue"}},
		{id: "N23", client: "cursor-cli", scope: "project", want: []string{`"Mcp(acme:delete_*)"`}, probe: &probe{kind: "mcp", target: "delete_issue", needle: "delete_issue"}},
	}
}

// Results of a row.
const (
	resultPass          = "pass"
	resultFail          = "FAIL"
	resultNotRun        = "not run"
	resultNotVerifiable = "not verifiable on a real client"
)

// summaryRow is one line of the job summary.
type summaryRow struct {
	id, client, scope, driver, result, detail string
}

// checkCompiled is the part of every row that needs no client: the native file holds every
// wanted entry and no hook registration, and an unverified mapping carries its compile note.
// It returns "" when the compile check holds.
func checkCompiled(m mapping, n nativeFile) string {
	var problems []string
	for _, w := range m.want {
		if !strings.Contains(n.text, w) {
			problems = append(problems, "native entry "+w+" missing")
		}
	}
	if m.client == "cursor-ide" && n.text != "" {
		problems = append(problems, "a native file for the Cursor IDE, which has none")
	}
	if strings.Contains(n.text, `"hooks"`) || strings.Contains(n.text, "guard hook") {
		problems = append(problems, "the native settings carry a Guard hook registration")
	}
	if m.probe == nil && m.argv == nil && !n.hasNote(m.note) {
		problems = append(problems, fmt.Sprintf("not marked in the compile report notes (want a note with %q)", m.note))
	}
	return strings.Join(problems, "; ")
}

// TestNativeMappings checks every mapping and writes the job summary (acceptance criteria 2
// and 3). Rows are filled in before their checks run, so a row that stops early is a failed
// row, never a missing one. Real probes run one at a time.
func TestNativeMappings(t *testing.T) {
	var rows []*summaryRow
	t.Cleanup(func() { writeSummary(t, rows) })
	for i, m := range mappings(newFixture(t)) {
		row := &summaryRow{id: m.id, client: m.client, scope: m.scope, driver: "compile", result: resultFail, detail: "did not complete"}
		rows = append(rows, row)
		t.Run(fmt.Sprintf("%02d-%s-%s", i, m.id, m.client), func(t *testing.T) {
			f := newFixture(t)
			m := mappings(f)[i]
			n, err := f.compileFor(t, m.client, m.scope, cmpOr(m.variant, variantTools))
			if err != nil {
				row.detail = err.Error()
				t.Fatalf("%s %s: %v", m.id, m.client, err)
			}
			if problem := checkCompiled(m, n); problem != "" {
				row.detail = problem
				t.Fatalf("%s %s: %s", m.id, m.client, problem)
			}
			switch {
			case m.argv != nil:
				row.driver = "codex execpolicy check"
				row.result, row.detail = execPolicy(t, n, m.argv)
			case m.probe != nil && realRun():
				row.driver = realLabel(m.client)
				var ok bool
				control := newFixture(t)
				ok, row.detail = probeWithControl(t, control, mappings(control)[i], f, m, n)
				row.result = map[bool]string{true: resultPass, false: resultFail}[ok]
			case m.probe != nil:
				row.result, row.detail = resultNotRun, "compiled; the real client runs with -native.real"
			default:
				row.result, row.detail = resultNotVerifiable, m.reason+"; marked in the compile notes"
			}
			if row.result == resultFail {
				t.Errorf("%s %s: %s", m.id, m.client, row.detail)
			}
		})
	}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// summary is the Markdown job summary: every mapping per client with its result.
func summary(rows []*summaryRow) string {
	var b strings.Builder
	b.WriteString("## Native mappings: policy-language.md B.6 N1-N23 with the Guard hook removed\n\n")
	b.WriteString("| Mapping | Client | Scope | Driver | Result | Detail |\n|---|---|---|---|---|---|\n")
	for _, r := range rows {
		cells := []string{r.id, r.client, r.scope, r.driver, r.result, r.detail}
		for i := range cells {
			cells[i] = strings.NewReplacer("|", `\|`, "\n", " ").Replace(cells[i])
		}
		b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
	}
	return b.String() + "\n"
}

func writeSummary(t *testing.T, rows []*summaryRow) {
	t.Helper()
	text := summary(rows)
	t.Log("\n" + text)
	path := flag.Lookup("native.summary").Value.String()
	if path == "" {
		return
	}
	file, err := os.OpenFile(filepath.Clean(path), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Errorf("job summary: %v", err)
		return
	}
	_, werr := file.WriteString(text)
	if cerr := file.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		t.Errorf("job summary: %v", werr)
	}
}
