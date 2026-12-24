// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"testing/fstest"
	"unicode"
	"unicode/utf8"
)

// The hook payload corpus of guard-runtime §20.1 item 2 and the hook-io golden set of §21.
const (
	payloadCorpusDir = "../../../testdata/fixtures/hook-payloads"
	hookIODir        = "../../../testdata/fixtures/hook-io"

	minPayloadsPerEvent = 30
	minCommandChars     = 64 << 10 // a 64 KiB command line
	minWriteBytes       = 2 << 20  // a 2 MiB Write payload
	maxFixtureBytes     = 4 << 20  // read bound per file; a larger file is a problem, not a crash

	// hookIOGoldenFiles is the number of files in docs/examples/guard/hook-io/ at the
	// time of the copy. The set started with 36; the directory holds 40.
	hookIOGoldenFiles = 40

	rowMCP     = "mcp__<server>__<tool>"
	rowMCPCur  = "MCP:<tool>"
	rowUnknown = "<unknown>"
)

// corpusKey is one client and one pre-execution event.
type corpusKey struct{ client, event string }

func (k corpusKey) String() string { return k.client + "/" + k.event }

// eventSpec describes one client and event: the tool rows of guard-classification §3.1-§3.3
// that the corpus must represent, and the payload field names of claude-code notes
// §3.4, cursor notes §2.3 and codex notes §3.4.
type eventSpec struct {
	key corpusKey
	// tools are the native tool names of the mapping table; nil for an event whose row is the
	// event itself (the Cursor specific events).
	tools []string
	// mcpPrefix is the tool-name prefix that selects the MCP row, empty when the event has none.
	mcpPrefix string
	required  []string
	allowed   []string
}

func eventSpecs() []eventSpec {
	cursorBase := []string{
		"conversation_id", "generation_id", "model", "hook_event_name", "cursor_version",
		"workspace_roots", "user_email", "transcript_path",
	}
	cursorOptional := []string{"model_id", "model_params"}
	claude := []string{"session_id", "transcript_path", "cwd", "hook_event_name", "tool_name", "tool_input", "tool_use_id"}
	codex := []string{"session_id", "transcript_path", "cwd", "hook_event_name", "model", "turn_id", "tool_name", "tool_use_id", "tool_input"}
	cursor := func(extra ...string) []string { return append(append([]string{}, cursorBase...), extra...) }
	return []eventSpec{
		{
			key: corpusKey{"claude-code", "PreToolUse"},
			tools: []string{
				"Bash", "PowerShell", "Read", "NotebookRead", "Glob", "Grep", "LS", "Write", "Edit",
				"MultiEdit", "NotebookEdit", "WebFetch", "WebSearch", "Agent", "Task", "TodoWrite",
				"TodoRead", "ExitPlanMode", "EnterPlanMode", "AskUserQuestion", "TaskStop", "TaskOutput",
				"BashOutput", "KillShell", "SubagentHandback", "EndConversation", "Skill", "SlashCommand",
				"Monitor",
			},
			mcpPrefix: "mcp__",
			required:  claude,
			allowed: append(append([]string{}, claude...),
				"prompt_id", "scratchpad_dir", "permission_mode", "effort", "agent_id", "agent_type", "mcp_server"),
		},
		{
			key:       corpusKey{"codex", "PreToolUse"},
			tools:     []string{"Bash", "apply_patch", "spawn_agent", "Agent", "view_image", "update_plan", "write_stdin"},
			mcpPrefix: "mcp__",
			required:  codex,
			allowed:   append(append([]string{}, codex...), "permission_mode"),
		},
		{
			key:       corpusKey{"cursor", "preToolUse"},
			tools:     []string{"Shell", "Read", "Write", "Delete", "Grep", "Task", "WebFetch", "WebSearch"},
			mcpPrefix: "MCP:",
			required:  cursor("tool_name", "tool_input", "tool_use_id", "cwd"),
			allowed:   append(cursor("tool_name", "tool_input", "tool_use_id", "cwd", "agent_message"), cursorOptional...),
		},
		{
			key:      corpusKey{"cursor", "beforeShellExecution"},
			required: cursor("command", "cwd", "sandbox"),
			allowed:  append(cursor("command", "cwd", "sandbox"), cursorOptional...),
		},
		{
			key:      corpusKey{"cursor", "beforeMCPExecution"},
			required: cursor("tool_name", "tool_input", "mcp_server_name"),
			allowed:  append(cursor("tool_name", "tool_input", "mcp_server_name", "url", "mcp_server_url", "command"), cursorOptional...),
		},
		{
			key:      corpusKey{"cursor", "beforeReadFile"},
			required: cursor("file_path", "content", "attachments"),
			allowed:  append(cursor("file_path", "content", "attachments"), cursorOptional...),
		},
	}
}

// requiredRows lists the rows a corpus for spec must contain.
func (s eventSpec) requiredRows() []string {
	if s.tools == nil {
		return []string{s.key.event}
	}
	rows := append([]string{}, s.tools...)
	switch s.mcpPrefix {
	case "mcp__":
		rows = append(rows, rowMCP)
	case "MCP:":
		rows = append(rows, rowMCPCur)
	}
	return append(rows, rowUnknown)
}

// rowOf names the mapping-table row of one payload.
func (s eventSpec) rowOf(p map[string]any) string {
	if s.tools == nil {
		return s.key.event
	}
	name, _ := p["tool_name"].(string)
	switch {
	case s.mcpPrefix == "mcp__" && strings.HasPrefix(name, "mcp__") && strings.Contains(name[len("mcp__"):], "__"):
		return rowMCP
	case s.mcpPrefix == "MCP:" && strings.HasPrefix(name, "MCP:") && len(name) > len("MCP:"):
		return rowMCPCur
	}
	for _, t := range s.tools {
		if t == name {
			return name
		}
	}
	return rowUnknown
}

// secretTemplate is the fixture template of testdata/README.md.
var secretTemplate = regexp.MustCompile(`\{\{secret:([a-z_]+):([0-9]+)\}\}`)

// syntheticSecrets are the values of the templates the corpus uses, assembled from parts so that
// no credential-shaped literal is stored in the repository.
func syntheticSecrets() map[string]string {
	return map[string]string{
		"github_token:1":      "gh" + "p_" + "0123456789abcdefghij" + "ABCDEFGHIJKLMNOP",
		"github_token:2":      "gh" + "p_" + "ZYXWVUTSRQPONMLKJIHG" + "fedcba9876543210",
		"aws_access_key_id:1": "AK" + "IA" + "EXAMPLE" + "SYNTHET1C",
	}
}

// credentialShapes are the contiguous credential forms that must never appear literally in the
// corpus (acceptance criterion 4); the expanded templates match some of them. Each form starts
// with one of its literal prefixes: the search for them is what keeps a 2 MiB payload cheap.
var credentialShapes = []credentialShape{ //nolint:gochecknoglobals // immutable test data
	newCredentialShape(`[A-Za-z0-9]{30,}`, "ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
	newCredentialShape(`[A-Za-z0-9_]{20,}`, "github_pat_"),
	newCredentialShape(`[0-9A-Z]{16}`, "AKIA", "ASIA"),
	newCredentialShape(`[A-Za-z0-9-]{10,}`, "xoxa-", "xoxb-", "xoxp-", "xoxo-", "xoxs-", "xoxr-"),
	newCredentialShape(`[A-Z ]*PRIVATE KEY-----`, "-----BEGIN "),
	newCredentialShape(`[A-Za-z0-9_-]{20,}`, "sk-"),
	newCredentialShape(`[A-Za-z0-9_-]{20}`, "glpat-"),
	newCredentialShape(`[0-9A-Za-z_-]{35}`, "AIza"),
}

type credentialShape struct {
	prefixes []string
	re       *regexp.Regexp // one of the prefixes, then the rest of the form
}

func newCredentialShape(rest string, prefixes ...string) credentialShape {
	quoted := make([]string, len(prefixes))
	for i, p := range prefixes {
		quoted[i] = regexp.QuoteMeta(p)
	}
	return credentialShape{prefixes, regexp.MustCompile("(?:" + strings.Join(quoted, "|") + ")" + rest)}
}

func hasCredentialShape(s string) bool {
	return slices.ContainsFunc(credentialShapes, func(c credentialShape) bool {
		return slices.ContainsFunc(c.prefixes, func(p string) bool { return strings.Contains(s, p) }) && c.re.MatchString(s)
	})
}

// expandSecrets replaces each template by its synthetic value; an unknown template is reported.
func expandSecrets(raw []byte) ([]byte, []string) {
	var unknown []string
	secrets := syntheticSecrets()
	out := secretTemplate.ReplaceAllFunc(raw, func(m []byte) []byte {
		sub := secretTemplate.FindSubmatch(m)
		v, ok := secrets[string(sub[1])+":"+string(sub[2])]
		if !ok {
			unknown = append(unknown, string(m))
			return m
		}
		return []byte(v)
	})
	return out, unknown
}

// corpusReport is the result of checking one payload corpus.
type corpusReport struct {
	inventory   []string
	cursorPaths map[string]bool
	counts      map[corpusKey]int
	rows        map[corpusKey]map[string]int
	maxCommand  int // longest command in characters over all shell payloads
	maxWrite    int // largest Write content in bytes
	templates   int // number of expanded secret templates
	problems    []string
}

// checkCorpus checks a corpus laid out as <client>/<event>/*.json. Problem messages name the file
// and the field, never the content.
func checkCorpus(fsys fs.FS) corpusReport {
	r := corpusReport{counts: map[corpusKey]int{}, rows: map[corpusKey]map[string]int{}, cursorPaths: map[string]bool{}}
	specs := map[corpusKey]eventSpec{}
	clients := map[string]bool{}
	for _, s := range eventSpecs() {
		specs[s.key] = s
		clients[s.key.client] = true
	}
	clientDirs, err := fs.ReadDir(fsys, ".")
	if err != nil {
		r.problems = append(r.problems, fmt.Sprintf("corpus root cannot be read: %v", err))
	}
	for _, c := range clientDirs {
		if !c.IsDir() || !clients[c.Name()] {
			r.problems = append(r.problems, fmt.Sprintf("%s: not a known client directory", c.Name()))
			continue
		}
		eventDirs, err := fs.ReadDir(fsys, c.Name())
		if err != nil {
			r.problems = append(r.problems, fmt.Sprintf("%s: cannot be read: %v", c.Name(), err))
			continue
		}
		for _, e := range eventDirs {
			key := corpusKey{c.Name(), e.Name()}
			spec, ok := specs[key]
			if !e.IsDir() || !ok {
				r.problems = append(r.problems, fmt.Sprintf("%s: not a known pre-execution event directory", key))
				continue
			}
			r.checkEvent(fsys, spec)
		}
	}
	for _, s := range eventSpecs() {
		if n := r.counts[s.key]; n < minPayloadsPerEvent {
			r.problems = append(r.problems, fmt.Sprintf("%s: %d payloads, want at least %d", s.key, n, minPayloadsPerEvent))
		}
		for _, row := range s.requiredRows() {
			if r.rows[s.key][row] == 0 {
				r.problems = append(r.problems, fmt.Sprintf("%s: no payload for tool row %s", s.key, row))
			}
		}
	}
	for _, tool := range []string{"Read", "Write", "Delete"} {
		for _, key := range []string{"file_path", "target_file", "path"} {
			variant := tool + " tool_input." + key
			if !r.cursorPaths[variant] {
				r.problems = append(r.problems, "cursor/preToolUse: no payload for "+variant)
			}
		}
	}
	if r.maxCommand < minCommandChars {
		r.problems = append(r.problems, fmt.Sprintf("longest command has %d characters, want at least %d", r.maxCommand, minCommandChars))
	}
	if r.maxWrite < minWriteBytes {
		r.problems = append(r.problems, fmt.Sprintf("largest Write payload has %d bytes, want at least %d", r.maxWrite, minWriteBytes))
	}
	sort.Strings(r.problems)
	return r
}

func (r *corpusReport) checkEvent(fsys fs.FS, spec eventSpec) {
	dir := spec.key.String()
	files, err := fs.ReadDir(fsys, dir)
	if err != nil {
		r.problems = append(r.problems, fmt.Sprintf("%s: cannot be read: %v", dir, err))
		return
	}
	if r.rows[spec.key] == nil {
		r.rows[spec.key] = map[string]int{}
	}
	for _, f := range files {
		name := path.Join(dir, f.Name())
		if !f.Type().IsRegular() || path.Ext(f.Name()) != ".json" {
			r.problems = append(r.problems, name+": not a regular .json file")
			continue
		}
		raw, err := readBounded(fsys, name)
		if err != nil {
			r.problems = append(r.problems, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		if problem := fixtureTextProblem(raw); problem != "" {
			r.problems = append(r.problems, name+": "+problem)
		}
		expanded, unknown := expandSecrets(raw)
		if len(unknown) > 0 {
			r.problems = append(r.problems, fmt.Sprintf("%s: %d unknown secret template(s)", name, len(unknown)))
		}
		r.templates += len(secretTemplate.FindAll(raw, -1)) - len(unknown)
		var p map[string]any
		if err := json.Unmarshal(expanded, &p); err != nil {
			r.problems = append(r.problems, name+": does not parse as a JSON object")
			continue
		}
		r.counts[spec.key]++
		r.checkPayload(name, spec, p)
		r.inventory = append(r.inventory, fmt.Sprintf("%s bytes=%d sha256=%x row=%q",
			name, len(raw), sha256.Sum256(raw), spec.rowOf(p)))
	}
}

// fixtureTextProblem checks every byte and decoded string, including object keys and nested
// values. Scan before expanding templates so synthetic credentials remain in memory only.
// Token iteration also checks strings in duplicate keys that Unmarshal would overwrite.
func fixtureTextProblem(raw []byte) string {
	if !utf8.Valid(raw) {
		return "invalid UTF-8"
	}
	if hasCredentialShape(string(raw)) {
		return "contains a contiguous credential-shaped literal; use a {{secret:…}} template"
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	for {
		token, err := dec.Token()
		if err != nil {
			// The corpus parser reports malformed JSON separately.
			return ""
		}
		s, ok := token.(string)
		if !ok {
			continue
		}
		if hasCredentialShape(s) {
			return "contains an escaped credential-shaped literal; use a {{secret:…}} template"
		}
		for _, c := range s {
			if ' ' <= c && c <= '~' {
				continue // printable ASCII, most of a large payload
			}
			if unicode.Is(unicode.Cf, c) || (unicode.IsControl(c) && c != '\n' && c != '\r' && c != '\t') {
				return "contains a hidden character (control or format)"
			}
		}
	}
}

func (r *corpusReport) checkPayload(name string, spec eventSpec, p map[string]any) {
	for _, k := range spec.required {
		if _, ok := p[k]; !ok {
			r.problems = append(r.problems, fmt.Sprintf("%s: missing field %s", name, k))
		}
	}
	allowed := map[string]bool{}
	for _, k := range spec.allowed {
		allowed[k] = true
	}
	for k := range p {
		if !allowed[k] {
			r.problems = append(r.problems, fmt.Sprintf("%s: field %q is not in the client's documented payload", name, k))
		}
	}
	if ev, _ := p["hook_event_name"].(string); ev != spec.key.event {
		r.problems = append(r.problems, fmt.Sprintf("%s: hook_event_name does not equal the event directory %s", name, spec.key.event))
	}
	row := spec.rowOf(p)
	r.rows[spec.key][row]++
	input, _ := p["tool_input"].(map[string]any)
	if spec.key == (corpusKey{"cursor", "preToolUse"}) && (row == "Read" || row == "Write" || row == "Delete") {
		for _, key := range []string{"file_path", "target_file", "path"} {
			if value, ok := input[key].(string); ok && value != "" {
				r.cursorPaths[row+" tool_input."+key] = true
			}
		}
	}
	switch spec.key.event {
	case "beforeShellExecution":
		if _, ok := p["command"].(string); !ok {
			r.problems = append(r.problems, name+": command is not a string")
		}
	case "beforeMCPExecution":
		if _, ok := p["tool_input"].(string); !ok {
			r.problems = append(r.problems, name+": tool_input is not a JSON string")
		}
	case "beforeReadFile":
		if _, ok := p["file_path"].(string); !ok {
			r.problems = append(r.problems, name+": file_path is not a string")
		}
	default:
		if input == nil {
			r.problems = append(r.problems, name+": tool_input is not an object")
		}
	}
	var cmd string
	switch {
	case spec.key.event == "beforeShellExecution":
		cmd, _ = p["command"].(string)
	case row == "Bash" || row == "Shell" || row == "PowerShell":
		cmd, _ = input["command"].(string)
	}
	r.maxCommand = max(r.maxCommand, utf8.RuneCountInString(cmd))
	if row == "Write" {
		content, _ := input["content"].(string)
		r.maxWrite = max(r.maxWrite, len(content))
	}
}

func readBounded(fsys fs.FS, name string) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxFixtureBytes+1))
	if cerr := f.Close(); err == nil && cerr != nil {
		err = cerr
	}
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	if len(raw) > maxFixtureBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxFixtureBytes)
	}
	return raw, nil
}

// TestFixtureCorpus checks the payload corpus: every payload parses, uses only documented field
// names, matches its event directory, and each client and pre-execution event has at least 30
// payloads covering every tool row of guard-classification §3.1-§3.3, an unknown tool, a
// 64 KiB command line and a 2 MiB Write payload; no credential-shaped literal is stored.
func TestFixtureCorpus(t *testing.T) {
	t.Parallel()

	r := checkCorpus(os.DirFS(payloadCorpusDir))
	for _, s := range eventSpecs() {
		t.Logf("%-32s %3d payloads, %2d tool rows", s.key, r.counts[s.key], len(r.rows[s.key]))
	}
	t.Logf("longest command %d characters; largest Write %d bytes; %d secret templates expanded",
		r.maxCommand, r.maxWrite, r.templates)
	for _, p := range r.problems {
		t.Error(p)
	}
	if r.templates == 0 {
		t.Error("no payload carries a {{secret:…}} template; the redaction tests need some")
	}
}

// goldenHookIO is the format of guard-runtime §21: {client, event, argv, stdin, expected}.
type goldenHookIO struct {
	Client   *string          `json:"client"`
	Event    *string          `json:"event"`
	Argv     []string         `json:"argv"`
	Stdin    *json.RawMessage `json:"stdin"`
	Expected *struct {
		Stdout   *string `json:"stdout"`
		Stderr   *string `json:"stderr"`
		ExitCode *int    `json:"exit_code"`
	} `json:"expected"`
}

// checkHookIO checks the golden set; it returns the number of files and the problems.
func checkHookIO(fsys fs.FS) (int, []string) {
	var problems []string
	files, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return 0, []string{fmt.Sprintf("hook-io cannot be read: %v", err)}
	}
	for _, f := range files {
		name := f.Name()
		if !f.Type().IsRegular() || path.Ext(name) != ".json" {
			problems = append(problems, name+": not a regular .json file")
			continue
		}
		raw, err := readBounded(fsys, name)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		if hasCredentialShape(string(raw)) {
			problems = append(problems, name+": contains a contiguous credential-shaped literal")
		}
		var g goldenHookIO
		if err := json.Unmarshal(raw, &g); err != nil {
			problems = append(problems, name+": does not parse as the hook-io format")
			continue
		}
		var stdin map[string]any
		switch {
		case g.Client == nil || g.Event == nil || g.Stdin == nil || g.Expected == nil || len(g.Argv) == 0:
			problems = append(problems, name+": missing one of client, event, argv, stdin, expected")
		case g.Expected.Stdout == nil || g.Expected.Stderr == nil || g.Expected.ExitCode == nil:
			problems = append(problems, name+": expected lacks stdout, stderr or exit_code")
		case json.Unmarshal(*g.Stdin, &stdin) != nil:
			problems = append(problems, name+": stdin is not a JSON object")
		case !strings.HasPrefix(name, *g.Client+"-"):
			problems = append(problems, name+": file name does not start with its client")
		case !strings.Contains(strings.Join(g.Argv, "\x00"), "--client\x00"+*g.Client+"\x00--event\x00"+*g.Event):
			problems = append(problems, name+": argv does not name its client and event")
		}
	}
	sort.Strings(problems)
	return len(files), problems
}

// TestFixtureCorpusHookIO checks the hook-io golden set copied from
// docs/examples/guard/hook-io/.
func TestFixtureCorpusHookIO(t *testing.T) {
	t.Parallel()

	n, problems := checkHookIO(os.DirFS(hookIODir))
	t.Logf("hook-io: %d golden files", n)
	if n != hookIOGoldenFiles {
		t.Errorf("hook-io holds %d files, want %d", n, hookIOGoldenFiles)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

// syntheticCorpus builds a minimal corpus in memory that passes checkCorpus. It is the base of the
// negative control: each mutation below must turn it into a corpus that fails.
func syntheticCorpus() fstest.MapFS {
	fsys := fstest.MapFS{}
	put := func(dir string, i int, p map[string]any) {
		raw, err := json.Marshal(p)
		if err != nil {
			panic(err) // a map of strings always marshals
		}
		fsys[fmt.Sprintf("%s/%03d.json", dir, i)] = &fstest.MapFile{Data: raw}
	}
	for _, s := range eventSpecs() {
		rows := s.requiredRows()
		for i := range max(len(rows), minPayloadsPerEvent) {
			p := map[string]any{}
			for _, k := range s.required {
				p[k] = "x"
			}
			p["hook_event_name"] = s.key.event
			row := rows[i%len(rows)]
			if s.tools == nil {
				if s.key.event == "beforeMCPExecution" {
					p["tool_input"] = `{"q":"x"}`
				}
			} else {
				name := row
				switch row {
				case rowMCP:
					name = "mcp__acme__search"
				case rowMCPCur:
					name = "MCP:search"
				case rowUnknown:
					name = "AcmeFutureTool"
				}
				p["tool_name"] = name
				p["tool_input"] = map[string]any{"command": "ls"}
				if s.key == (corpusKey{"cursor", "preToolUse"}) && (row == "Read" || row == "Write" || row == "Delete") {
					keys := []string{"file_path", "target_file", "path"}
					p["tool_input"] = map[string]any{keys[i/len(rows)]: "/work/acme/a.txt"}
				}
			}
			put(s.key.String(), i, p)
		}
	}
	fsys["claude-code/PreToolUse/big-bash.json"] = &fstest.MapFile{Data: mustJSON(map[string]any{
		"session_id": "s", "transcript_path": "t", "cwd": "/work/acme", "hook_event_name": "PreToolUse",
		"tool_name": "Bash", "tool_use_id": "u", "tool_input": map[string]any{"command": "echo " + strings.Repeat("a", minCommandChars-len("echo "))},
	})}
	fsys["claude-code/PreToolUse/big-write.json"] = &fstest.MapFile{Data: mustJSON(map[string]any{
		"session_id": "s", "transcript_path": "t", "cwd": "/work/acme", "hook_event_name": "PreToolUse",
		"tool_name": "Write", "tool_use_id": "u", "tool_input": map[string]any{"file_path": "/work/acme/a.txt", "content": strings.Repeat("b", minWriteBytes)},
	})}
	fsys["codex/PreToolUse/secret.json"] = &fstest.MapFile{Data: mustJSON(map[string]any{
		"session_id": "s", "transcript_path": nil, "cwd": "/work/acme", "hook_event_name": "PreToolUse", "model": "m",
		"turn_id": "t", "tool_name": "Bash", "tool_use_id": "u", "tool_input": map[string]any{"command": "export T={{secret:github_token:1}}"},
	})}
	return fsys
}

func mustJSON(v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err) // test data of maps and strings always marshals
	}
	return raw
}

// TestFixtureCorpusNegativeControl is the test of the test: a valid
// synthetic corpus passes, and each deliberately broken variant is caught with the named problem.
func TestFixtureCorpusNegativeControl(t *testing.T) {
	t.Parallel()

	if r := checkCorpus(syntheticCorpus()); len(r.problems) != 0 {
		t.Fatalf("the valid synthetic corpus fails, so the control proves nothing: %q", r.problems)
	}

	first := "claude-code/PreToolUse/000.json"
	tests := []struct {
		name   string
		mutate func(fstest.MapFS)
		want   string
	}{
		{"payload is not JSON", func(m fstest.MapFS) { m[first].Data = []byte(`{"tool_name":`) }, "does not parse as a JSON object"},
		{
			"one payload too few", func(m fstest.MapFS) { delete(m, "cursor/beforeReadFile/029.json") },
			"cursor/beforeReadFile: 29 payloads, want at least 30",
		},
		{"tool row missing", func(m fstest.MapFS) {
			for name, f := range m {
				if strings.HasPrefix(name, "codex/") {
					f.Data = bytes.ReplaceAll(f.Data, []byte(`"apply_patch"`), []byte(`"Bash"`))
				}
			}
		}, "codex/PreToolUse: no payload for tool row apply_patch"},
		{"unknown tool row missing", func(m fstest.MapFS) {
			for _, f := range m {
				f.Data = bytes.ReplaceAll(f.Data, []byte(`"AcmeFutureTool"`), []byte(`"Shell"`))
			}
		}, "cursor/preToolUse: no payload for tool row <unknown>"},
		{"event name mismatch", func(m fstest.MapFS) {
			m[first].Data = bytes.Replace(m[first].Data, []byte(`"PreToolUse"`), []byte(`"PostToolUse"`), 1)
		}, "hook_event_name does not equal the event directory"},
		{"undocumented field", func(m fstest.MapFS) {
			m[first].Data = bytes.Replace(m[first].Data, []byte(`{`), []byte(`{"toolName":"Bash",`), 1)
		}, `field "toolName" is not in the client's documented payload`},
		{"required field missing", func(m fstest.MapFS) {
			m[first].Data = bytes.Replace(m[first].Data, []byte(`"tool_use_id"`), []byte(`"agent_id"`), 1)
		}, "missing field tool_use_id"},
		{"contiguous credential literal", func(m fstest.MapFS) {
			m["codex/PreToolUse/secret.json"].Data = []byte(strings.ReplaceAll(string(m["codex/PreToolUse/secret.json"].Data),
				"{{secret:github_token:1}}", syntheticSecrets()["github_token:1"]))
		}, "contains a contiguous credential-shaped literal"},
		{"invalid UTF-8", func(m fstest.MapFS) {
			m[first].Data = bytes.Replace(m[first].Data, []byte(`"command":"ls"`),
				append([]byte(`"command":"`), 0xff, '"'), 1)
		}, "invalid UTF-8"},
		{"escaped hidden character", func(m fstest.MapFS) {
			m[first].Data = bytes.Replace(m[first].Data, []byte(`"command":"ls"`),
				[]byte(`"command":"ls\u202e"`), 1)
		}, "hidden character"},
		{"nested hidden character", func(m fstest.MapFS) {
			m[first].Data = bytes.Replace(m[first].Data, []byte(`"command":"ls"`),
				[]byte(`"command":"ls","args":[{"value":"x\u0000"}]`), 1)
		}, "hidden character"},
		{"hidden character in key", func(m fstest.MapFS) {
			m[first].Data = bytes.Replace(m[first].Data, []byte(`"command":"ls"`),
				[]byte(`"command":"ls","x\u200b":"value"`), 1)
		}, "hidden character"},
		{"escaped credential literal", func(m fstest.MapFS) {
			literal := strings.Replace(syntheticSecrets()["github_token:1"], "p", `\u0070`, 1)
			m["codex/PreToolUse/secret.json"].Data = bytes.ReplaceAll(m["codex/PreToolUse/secret.json"].Data,
				[]byte("{{secret:github_token:1}}"), []byte(literal))
		}, "credential-shaped literal"},
		{"unknown secret template", func(m fstest.MapFS) {
			m["codex/PreToolUse/secret.json"].Data = bytes.ReplaceAll(m["codex/PreToolUse/secret.json"].Data,
				[]byte("github_token:1"), []byte("github_token:9"))
		}, "unknown secret template"},
		{"command one character short", func(m fstest.MapFS) {
			m["claude-code/PreToolUse/big-bash.json"].Data = bytes.Replace(m["claude-code/PreToolUse/big-bash.json"].Data, []byte("echo "), []byte("echo"), 1)
		}, "longest command has 65535 characters"},
		{"Write payload one byte short", func(m fstest.MapFS) {
			m["claude-code/PreToolUse/big-write.json"].Data = bytes.Replace(m["claude-code/PreToolUse/big-write.json"].Data, []byte("bb"), []byte("b"), 1)
		}, "largest Write payload has 2097151 bytes"},
		{"unknown client directory", func(m fstest.MapFS) {
			m["acme-client/PreToolUse/000.json"] = &fstest.MapFile{Data: []byte(`{}`)}
		}, "acme-client: not a known client directory"},
		{"post-execution event directory", func(m fstest.MapFS) {
			m["cursor/postToolUse/000.json"] = &fstest.MapFile{Data: []byte(`{}`)}
		}, "cursor/postToolUse: not a known pre-execution event directory"},
		{"file is not JSON", func(m fstest.MapFS) {
			m["cursor/preToolUse/notes.txt"] = &fstest.MapFile{Data: []byte(`x`)}
		}, "notes.txt: not a regular .json file"},
		{"empty corpus", func(m fstest.MapFS) {
			for k := range m {
				delete(m, k)
			}
		}, "claude-code/PreToolUse: 0 payloads, want at least 30"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := syntheticCorpus()
			tt.mutate(m)
			r := checkCorpus(m)
			if !strings.Contains(strings.Join(r.problems, "\n"), tt.want) {
				t.Errorf("broken corpus not caught: want a problem containing %q, got %q", tt.want, r.problems)
			}
		})
	}
}

// TestCredentialShapes finds each form after each of its prefixes and not one character short.
func TestCredentialShapes(t *testing.T) {
	t.Parallel()

	rests := []string{
		strings.Repeat("A", 30), strings.Repeat("A", 20), strings.Repeat("A", 16), strings.Repeat("A", 10),
		"EC PRIVATE KEY-----", strings.Repeat("A", 20), strings.Repeat("A", 20), strings.Repeat("A", 35),
	}
	if len(rests) != len(credentialShapes) {
		t.Fatalf("%d forms, %d samples", len(credentialShapes), len(rests))
	}
	for i, shape := range credentialShapes {
		for _, prefix := range shape.prefixes {
			if s := "x " + prefix + rests[i]; !hasCredentialShape(s) || hasCredentialShape(s[:len(s)-1]) {
				t.Errorf("form %d, prefix %q: found %t, one character short %t; want true, false", i, prefix, hasCredentialShape(s), hasCredentialShape(s[:len(s)-1]))
			}
		}
	}
}

// TestFixtureCorpusHookIONegativeControl breaks one golden file in each way the check knows.
func TestFixtureCorpusHookIONegativeControl(t *testing.T) {
	t.Parallel()

	valid := `{"client":"codex","event":"PreToolUse","argv":["secruna","guard","hook","--client","codex","--event","PreToolUse"],` +
		`"stdin":{"hook_event_name":"PreToolUse"},"expected":{"stdout":"","stderr":"","exit_code":0}}`
	if n, problems := checkHookIO(fstest.MapFS{"codex-PreToolUse-x.json": {Data: []byte(valid)}}); n != 1 || len(problems) != 0 {
		t.Fatalf("valid golden file fails: %d files, %q", n, problems)
	}
	tests := []struct{ name, data, want string }{
		{"not JSON", `{`, "does not parse"},
		{"no expected", strings.Replace(valid, `"expected"`, `"expect"`, 1), "missing one of"},
		{"no exit code", strings.Replace(valid, `"exit_code"`, `"exit"`, 1), "expected lacks"},
		{"stdin not an object", strings.Replace(valid, `{"hook_event_name":"PreToolUse"}`, `"x"`, 1), "stdin is not a JSON object"},
		{"argv names another event", strings.Replace(valid, `"--event","PreToolUse"`, `"--event","PostToolUse"`, 1), "argv does not name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, problems := checkHookIO(fstest.MapFS{"codex-PreToolUse-x.json": {Data: []byte(tt.data)}})
			if !strings.Contains(strings.Join(problems, "\n"), tt.want) {
				t.Errorf("broken golden file not caught: want %q, got %q", tt.want, problems)
			}
		})
	}
}

// TestFixtureCorpusCursorPathsNegativeControl keeps all three UNVERIFIED path-key variants
// for each Cursor file tool reviewable; losing a variant must fail even when row counts pass.
func TestFixtureCorpusCursorPathsNegativeControl(t *testing.T) {
	t.Parallel()
	if r := checkCorpus(syntheticCorpus()); len(r.problems) != 0 {
		t.Fatalf("valid corpus fails: %q", r.problems)
	}
	for _, tool := range []string{"Read", "Write", "Delete"} {
		for _, key := range []string{"file_path", "target_file", "path"} {
			t.Run(tool+"/"+key, func(t *testing.T) {
				t.Parallel()
				m := syntheticCorpus()
				for name, f := range m {
					if !strings.HasPrefix(name, "cursor/preToolUse/") {
						continue
					}
					var p map[string]any
					if err := json.Unmarshal(f.Data, &p); err != nil {
						t.Fatal(err)
					}
					if p["tool_name"] == tool {
						delete(p["tool_input"].(map[string]any), key)
						f.Data = mustJSON(p)
					}
				}
				want := "cursor/preToolUse: no payload for " + tool + " tool_input." + key
				if r := checkCorpus(m); !strings.Contains(strings.Join(r.problems, "\n"), want) {
					t.Errorf("missing path-key variant not caught: want %q, got %q", want, r.problems)
				}
			})
		}
	}
}

// TestFixtureCorpusReviewInventory identifies every fully checked payload without printing its
// content. Hashes bind a compact review log to all bytes, including tails of the large fixtures.
func TestFixtureCorpusReviewInventory(t *testing.T) {
	t.Parallel()
	r := checkCorpus(os.DirFS(payloadCorpusDir))
	for _, problem := range r.problems {
		t.Error(problem)
	}
	for _, entry := range r.inventory {
		t.Log(entry)
	}
	t.Logf("inventory: %d complete payloads; %d Cursor path-key variants", len(r.inventory), len(r.cursorPaths))
}

// TestFixtureCorpusLargeTailNegativeControl proves the text check reaches beyond the regions
// truncated in the original review, both in raw strings and in JSON escape sequences.
func TestFixtureCorpusLargeTailNegativeControl(t *testing.T) {
	t.Parallel()
	for _, size := range []int{minCommandChars, minWriteBytes} {
		t.Run(fmt.Sprintf("after-%d-bytes", size), func(t *testing.T) {
			t.Parallel()
			prefix := `{"content":"` + strings.Repeat("a", size)
			if problem := fixtureTextProblem([]byte(prefix + `"}`)); problem != "" {
				t.Fatalf("valid large string fails: %s", problem)
			}
			for _, tc := range []struct{ name, tail, want string }{
				{"hidden", `\u202e`, "hidden character"},
				{"credential", syntheticSecrets()["github_token:1"], "credential-shaped literal"},
				{"escaped credential", strings.Replace(syntheticSecrets()["github_token:1"], "p", `\u0070`, 1), "credential-shaped literal"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if got := fixtureTextProblem([]byte(prefix + tc.tail + `"}`)); !strings.Contains(got, tc.want) {
						t.Errorf("corrupt tail not caught: want %q, got %q", tc.want, got)
					}
				})
			}
		})
	}
}
