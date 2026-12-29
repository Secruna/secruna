// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package guard_test

// The marker test of guard-runtime §22 row "Redaction" (FR-3.12, NFR-3.8, PRD §11.4
// criterion 7, US-3.7 row 2): a synthetic token placed in every tool-input field (every
// value at any depth, whatever its JSON type, and a member name of every object) and in the
// working directory of every payload template of every client appears in no hook answer,
// no output of guard log, report, explain, status, doctor and apply --dry-run, and no file
// under SECRUNA_HOME, which holds the event log and the pending-decision records. The test
// first requires that every hook run exited 0 or 2, that guard log holds one guard.decision
// record per run, and that at least one pending-decision record exists, so that the search
// cannot pass on records that were never written. The negative controls repeat the run with
// scratch builds in which one redaction point (the event writer's limit, or the redactor) is
// disabled, and require the same assertions to fail. The test needs a POSIX shell and grep:
// it runs on Linux and macOS, not on Windows.

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/test/acceptance/guard/guardtest"
)

const corpus = "../../test/acceptance/guard/testdata/payloads"

// Keep the less common tool surfaces in the marker corpus: removing one must fail
// even though walking every remaining field would still succeed.
func TestRedactionCorpusSurfaces(t *testing.T) {
	for _, tc := range []struct{ client, kind, event, tool string }{
		{"claude-code", "multi-edit", "PreToolUse", "MultiEdit"},
		{"claude-code", "notebook-edit", "PreToolUse", "NotebookEdit"},
		{"claude-code", "powershell", "PreToolUse", "PowerShell"},
		{"cursor-native", "shell", "beforeShellExecution", ""},
		{"cursor-native", "read", "beforeReadFile", ""},
		{"cursor-native", "mcp-nested", "beforeMCPExecution", "create_issue"},
	} {
		t.Run(tc.client+"/"+tc.kind, func(t *testing.T) {
			p := loadTemplates(t, tc.client)[tc.kind]
			if p["hook_event_name"] != tc.event || (tc.tool != "" && p["tool_name"] != tc.tool) {
				t.Error("missing payload for the required event and tool")
			}
		})
	}
}

// redactionClient is a client of the corpus and the --client of its registration.
type redactionClient struct{ name, hookClient, installs string }

func redactionClients() []redactionClient {
	return []redactionClient{
		{"claude-code", "claude-code", "claude-code"},
		{"cursor", "claude-code", "claude-code"}, // the Cursor CLI runs the imported Claude Code registration
		{"codex", "codex", "codex"},
		{"cursor-native", "cursor", "cursor"},
	}
}

// redactionBin names a secruna binary (built with -tags=testkeys) to test in place of the one
// TestRedactionMarker builds.
var redactionBin = flag.String("guard.bin", "", "test this secruna binary instead of building one") //nolint:gochecknoglobals // test flag

func TestRedactionMarker(t *testing.T) {
	m := guardtest.Marker(t, "internal/guard/redaction")
	bin := *redactionBin
	if bin == "" {
		bin = build(t, nil)
	}
	for _, p := range markerProblems(t, m, bin, nil) {
		t.Error(p)
	}
	// Negative controls of the evidence and of the walk, on the same binary: a home in which
	// no hook ran has no records, and a marker planted in a pending-decision record is found.
	t.Run("negative-control", func(t *testing.T) {
		empty := newRedactionRun(t, m, "enforce")
		empty.ids = []string{"toolu_marker999"}
		empty.nativeSessions = []string{"session-native999"}
		if got := empty.evidence(t, bin); len(got) != 3 {
			t.Errorf("evidence of a home with no hook run: got %q, want missing tool and native decisions and no pending record", got)
		}
		planted := filepath.Join(empty.home, "state", "grants", "pending", "d_000000.json")
		guardtest.WriteFiles(t, map[string][]byte{planted: []byte(`{"rule_id":"` + m + `"}`)})
		if !slices.Contains(guardtest.Leaks(t, m, empty.home, nil), "file "+planted) {
			t.Error("the walk of SECRUNA_HOME did not find the marker planted in a pending-decision record")
		}
	})
}

// markerProblems runs the whole marker test with bin, the hooks over the fields that keep
// selects (nil: all), and returns every problem it finds. TestRedactionMarker requires none;
// the negative controls require the leak and grep problems on a scratch build.
func markerProblems(t *testing.T, m, bin string, keep func(field string) bool) []string {
	t.Helper()
	run := newRedactionRun(t, m, "enforce")
	outputs := run.hooks(t, bin, keep)
	for _, p := range run.evidence(t, bin) {
		run.problems = append(run.problems, "the hook runs left no evidence to search: "+p)
	}
	for name, out := range run.cli(t, bin, cliCommands(run)) {
		outputs[name] = out
	}
	// apply validates the policy's embedded tests, which the baseline writes for observe mode;
	// its dry-run diff of the user's settings does not depend on the mode.
	observe := newRedactionRun(t, m, "observe")
	if err := os.Remove(filepath.Join(observe.home, "state", "applied.json")); err != nil { // a first install
		t.Fatal(err)
	}
	for name, out := range observe.cli(t, bin, [][]string{{"guard", "apply", "--dry-run", "--client", "claude-code"}}) {
		outputs[name] = out
	}
	problems := slices.Concat(run.problems, observe.problems)
	for _, l := range append(guardtest.Leaks(t, m, run.home, outputs), guardtest.Leaks(t, m, observe.home, nil)...) {
		problems = append(problems, "the marker is in the "+l)
	}
	if code := exitOf(exec.CommandContext(t.Context(), "grep", "-r", "-i", "-F", "-q", "--", m, run.home)); code != 1 {
		problems = append(problems, fmt.Sprintf("grep -r of the marker over SECRUNA_HOME exited %d, want 1 (no match)", code))
	}
	return problems
}

// scratch is one redaction point disabled in a scratch build: the file under the repository
// root, the line that redacts, and what replaces it.
type scratch struct{ file, point, broken string }

// TestRedactionMarkerNegativeControl disables one redaction point at a time in a scratch build
// and requires the assertions of TestRedactionMarker to fail where that point is the only
// protection. The event writer's limit (R2) is checked on the working directory, where the
// grep exit code and the file walk must fail. The redactor itself (pkg/secrets, every form)
// is checked with the hook runs over the tool-input fields alone, so that the working
// directory, which the high_entropy_unkeyed pattern may redact on its own, does not decide
// the result; there the CLI outputs (R7) must fail. A standard-detail record holds no tool
// input, so with the redactor off the tool-input fields still reach no file and no hook answer;
// for the nested fields a scratch build whose hook records the tool input must fail instead.
func TestRedactionMarkerNegativeControl(t *testing.T) {
	m := guardtest.Marker(t, "internal/guard/redaction")
	for _, tc := range []struct {
		name string
		off  scratch
		keep func(field string) bool
		want []string // a reported problem must contain each
	}{{
		name: "event writer limit, working directory",
		off:  scratch{"pkg/event/build.go", "out = set.Redact(text, secrets.FormLog)", "out = text"},
		keep: func(field string) bool { return field == "cwd" },
		want: []string{"the marker is in the file ", "grep -r of the marker over SECRUNA_HOME exited 0"},
	}, {
		name: "hook that records the tool input, nested fields",
		off: scratch{
			"internal/guard/hook/pipeline.go",
			"NativeTool: a.NativeTool, ToolUseID: a.ToolUseID, Kind: a.Kind, SessionID",
			"NativeTool: string(a.MCP.Args), ToolUseID: a.ToolUseID, Kind: a.Kind, SessionID",
		},
		keep: func(field string) bool { return strings.HasPrefix(field, "tool_input.fields.") }, // MCP calls only
		want: []string{"the marker is in the file ", "grep -r of the marker over SECRUNA_HOME exited 0"},
	}, {
		name: "redactor, tool-input fields",
		off:  scratch{"pkg/secrets/redact.go", "ms := s.redactMatches(text, keyName)", "ms := s.redactMatches(text, keyName)[:0]"},
		keep: func(field string) bool { return field != "cwd" && field != "workspace_roots.0" },
		want: []string{
			"the marker is in the output of secruna guard explain --shell ",
			"the marker is in the output of secruna guard explain --read ",
			"the marker is in the output of secruna guard explain --mcp ",
			"the marker is in the output of secruna guard explain --fetch ",
			"the marker is in the output of secruna guard apply --dry-run",
		},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			src, err := os.ReadFile(filepath.Join("../..", tc.off.file))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Count(src, []byte(tc.off.point)) != 1 {
				t.Fatalf("%s no longer has exactly one %q; update the scratch build", tc.off.file, tc.off.point)
			}
			bin := build(t, map[string][]byte{tc.off.file: bytes.Replace(src, []byte(tc.off.point), []byte(tc.off.broken), 1)})
			problems := markerProblems(t, m, bin, tc.keep)
			for _, want := range tc.want {
				if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, want) }) {
					t.Errorf("with the redaction point off the marker test reports no %q; it reports %.2000q", want, strings.ReplaceAll(strings.Join(problems, "\n"), m, "<marker>"))
				}
			}
		})
	}
}

// build compiles cmd/secruna with the tag testkeys; files (path under the repository root:
// content) replace their sources through -overlay (the scratch build).
func build(t *testing.T, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	args := []string{"build", "-tags=testkeys", "-o", filepath.Join(dir, "secruna")}
	if len(files) > 0 {
		replace := map[string]string{}
		write := map[string][]byte{}
		for name, data := range files {
			abs, err := filepath.Abs(filepath.Join("../..", name))
			if err != nil {
				t.Fatal(err)
			}
			replace[abs] = filepath.Join(dir, "overlay", name)
			write[replace[abs]] = data
		}
		overlay, err := json.Marshal(map[string]any{"Replace": replace})
		if err != nil {
			t.Fatal(err)
		}
		write[filepath.Join(dir, "overlay.json")] = overlay
		guardtest.WriteFiles(t, write)
		args = append(args, "-overlay="+filepath.Join(dir, "overlay.json"))
	}
	cmd := exec.CommandContext(t.Context(), "../../tools/go", append(args, "../../cmd/secruna")...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	return filepath.Join(dir, "secruna")
}

// redactionRun is one enforce-mode Guard home with every client installed, a user home whose
// Claude Code settings carry the marker, and a project.
type redactionRun struct {
	marker, user, home, repo, stubs string
	ids                             []string // the tool_use_id of every hook run, in order
	nativeSessions                  []string // native Cursor events have no tool_use_id
	problems                        []string // hook runs and commands that did not do their work
}

// evidence reports what the run must have written for the walk of SECRUNA_HOME to mean
// anything: one guard.decision record per hook run in "guard log --json", and at least one
// pending-decision record (an Ask resolved by the out-of-band grant) under state/grants/pending.
func (r *redactionRun) evidence(t *testing.T, bin string) []string {
	t.Helper()
	var problems []string
	code, out := r.exec(t, false, nil, bin, "guard", "log", "--json")
	if code != 0 {
		return append(problems, fmt.Sprintf("guard log --json exited %d", code))
	}
	decided := map[string]bool{}
	sessions := map[string]bool{}
	for line := range strings.SplitSeq(out, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e struct {
			Type      string `json:"type"`
			ToolUseID string `json:"tool_use_id"`
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return append(problems, "guard log --json printed a line that is not a JSON object")
		}
		if e.Type == "guard.decision" {
			decided[e.ToolUseID] = true
			sessions[e.SessionID] = true
		}
	}
	for _, id := range r.ids {
		if !decided[id] {
			problems = append(problems, "no guard.decision record for "+id)
		}
	}
	for _, id := range r.nativeSessions {
		if !sessions[id] {
			problems = append(problems, "no guard.decision record for native session "+id)
		}
	}
	pending, err := filepath.Glob(filepath.Join(r.home, "state", "grants", "pending", "d_*.json"))
	if err != nil || len(pending) == 0 {
		problems = append(problems, "no pending-decision record under SECRUNA_HOME/state/grants/pending")
	}
	return problems
}

func newRedactionRun(t *testing.T, m, mode string) *redactionRun {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := &redactionRun{marker: m, user: filepath.Join(dir, "user"), repo: filepath.Join(dir, "repo"), stubs: filepath.Join(dir, "bin")}
	r.home = filepath.Join(r.user, ".secruna") // guard status reads only $HOME/.secruna
	applied := `{"schema":"secruna.applied/v1","installs":[` +
		`{"client":"claude-code","scope":"user","mode":"` + mode + `","files":[]},` +
		`{"client":"codex","scope":"user","mode":"` + mode + `","files":[]}]}`
	guardtest.WriteFiles(t, map[string][]byte{
		filepath.Join(r.home, "policy.yaml"):              guardtest.Baseline(t, "../..", mode),
		filepath.Join(r.home, "state", "applied.json"):    []byte(applied),
		filepath.Join(r.repo, ".git", "HEAD"):             []byte("ref: refs/heads/main\n"),
		filepath.Join(r.user, ".claude", "settings.json"): []byte(`{"env":{"API_TOKEN":"` + m + `"},"model":"opus"}` + "\n"),
		filepath.Join(r.stubs, "claude"):                  []byte("#!/bin/sh\necho '2.1.331 (Claude Code)'\n"),
	})
	if err := os.Chmod(filepath.Join(r.stubs, "claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	return r
}

// env is the environment of every command: guardtest.Env of the run, the stand-in claude
// first on PATH, and SECRUNA_UNATTENDED=1 when unattended.
func (r *redactionRun) env(base []string, unattended bool) []string {
	env := guardtest.PathFirst(guardtest.Env(base, r.user, r.home), r.stubs)
	if unattended {
		env = append(env, "SECRUNA_UNATTENDED=1")
	}
	return env
}

// exec runs bin in the project in an interactive or unattended session and returns its exit
// code and its combined output.
func (r *redactionRun) exec(t *testing.T, unattended bool, stdin []byte, bin string, args ...string) (int, string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), bin, args...)
	cmd.Dir = r.repo
	cmd.Env = r.env(cmd.Environ(), unattended)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	return exitOf(cmd), out.String()
}

func exitOf(cmd *exec.Cmd) int {
	if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
		return -1
	}
	return cmd.ProcessState.ExitCode()
}

// hooks runs, for every client, template and tool-input field (plus "cwd") that keep selects
// (nil: all), the template with the marker placed in that field through the hook, in an
// interactive and an unattended session, and returns each answer by name. A run that exits
// other than 0 (an answer) or 2 (a block) did not do its work and is a problem: its
// absent records would prove no redaction.
func (r *redactionRun) hooks(t *testing.T, bin string, keep func(field string) bool) map[string]string {
	t.Helper()
	outputs := map[string]string{}
	r.ids = nil
	r.nativeSessions = nil
	n := 0
	for _, c := range redactionClients() {
		for _, kind := range templateKinds(t, c.name) {
			for _, field := range fields(t, c.name, kind) {
				if keep != nil && !keep(field) {
					continue
				}
				for _, unattended := range []bool{false, true} {
					n++
					id := fmt.Sprintf("toolu_marker%03d", n)
					payload := r.payload(t, c.name, kind, field, id)
					event := "PreToolUse"
					if c.name == "cursor-native" {
						event, _ = loadTemplates(t, c.name)[kind]["hook_event_name"].(string)
					}
					code, out := r.exec(t, unattended, payload, bin, "guard", "hook", "--client", c.hookClient, "--event", event, "--home", r.home)
					name := fmt.Sprintf("hook answer %s %s %s unattended=%v", c.name, kind, field, unattended)
					if code != 0 && code != 2 {
						r.problems = append(r.problems, fmt.Sprintf("%s: the hook exited %d, want 0 or 2: %.300q", name, code, strings.ReplaceAll(out, r.marker, "<marker>")))
					}
					outputs[name] = out
					if c.name == "cursor-native" {
						r.nativeSessions = append(r.nativeSessions, "session-"+id)
					} else {
						r.ids = append(r.ids, id)
					}
				}
			}
		}
	}
	if n == 0 {
		t.Fatal("no payload was run")
	}
	return outputs
}

func loadTemplates(t *testing.T, client string) map[string]map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(corpus, client+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for kind, v := range all {
		var p map[string]any
		if kind == "source" || json.Unmarshal(v, &p) != nil {
			continue
		}
		// beforeMCPExecution carries a JSON object encoded as a string.
		if input, ok := p["tool_input"].(string); ok {
			var decoded map[string]any
			if err := json.Unmarshal([]byte(input), &decoded); err != nil {
				t.Fatal(err)
			}
			p["tool_input"] = decoded
		}
		out[kind] = p
	}
	return out
}

func templateKinds(t *testing.T, client string) []string {
	t.Helper()
	var kinds []string
	for k := range loadTemplates(t, client) {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	return kinds
}

// memberName is the last segment of a field that stands for a new member whose name holds the
// marker, not for the value of a member of the template.
const memberName = "<name>"

// workingDir is the field of p that carries the working directory: cwd, or the first workspace
// root in the payloads that Cursor sends without cwd.
func workingDir(p map[string]any) string {
	if _, ok := p["cwd"]; ok {
		return "cwd"
	}
	return "workspace_roots.0"
}

// fields are the working directory and the dotted paths of every scalar value and object member name
// in tool_input. Native Cursor events also carry inputs at the payload root; MCP
// arguments are decoded before walking and encoded back into a string on the wire.
// An array index is a path segment.
func fields(t *testing.T, client, kind string) []string {
	t.Helper()
	p := loadTemplates(t, client)[kind]
	if client == "cursor-native" {
		var out []string
		for _, key := range []string{"cwd", "workspace_roots", "command", "file_path", "content", "attachments", "tool_input"} {
			if value, ok := p[key]; ok {
				out = append(out, leaves(key, value)...)
			}
		}
		sort.Strings(out)
		return out
	}
	input, ok := p["tool_input"].(map[string]any)
	if !ok {
		t.Fatalf("%s %s has no tool_input object", client, kind)
	}
	out := append([]string{workingDir(p)}, leaves("tool_input", input)...)
	sort.Strings(out[1:])
	return out
}

func leaves(path string, v any) []string {
	var out []string
	switch v := v.(type) {
	case map[string]any:
		out = append(out, path+"."+memberName)
		for k, member := range v {
			out = append(out, leaves(path+"."+k, member)...)
		}
	case []any:
		for i, element := range v {
			out = append(out, leaves(path+"."+strconv.Itoa(i), element)...)
		}
	default:
		out = append(out, path)
	}
	return out
}

// place puts the marker at path (the segments of a field) in v: appended to a string, in place
// of a number, a boolean or null, or as the name of a new member. It reports whether v has path.
func place(v any, path []string, m string) (any, bool) {
	if len(path) == 0 {
		switch v := v.(type) {
		case string:
			return v + " " + m, true
		case map[string]any, []any:
			return v, false
		}
		return m, true
	}
	ok := false
	switch v := v.(type) {
	case map[string]any:
		if path[0] == memberName {
			v[m] = "value"
			return v, len(path) == 1
		}
		if member, has := v[path[0]]; has {
			v[path[0]], ok = place(member, path[1:], m)
		}
	case []any:
		if i, err := strconv.Atoi(path[0]); err == nil && i >= 0 && i < len(v) {
			v[i], ok = place(v[i], path[1:], m)
		}
	}
	return v, ok
}

// TestRedactionFields checks the field walk itself: it reaches nested members, array elements,
// values that are no string and member names, and the marker is in each payload it makes.
func TestRedactionFields(t *testing.T) {
	const m = "synthetic-marker"
	run := &redactionRun{marker: m, repo: "/srv/repo"}
	for _, c := range redactionClients() {
		got := fields(t, c.name, "mcp-nested")
		want := []string{
			"cwd", "tool_input.<name>", "tool_input.draft", "tool_input.fields.<name>", "tool_input.fields.links.0.<name>",
			"tool_input.fields.links.0.url", "tool_input.fields.note", "tool_input.labels.0", "tool_input.parent", "tool_input.priority", "tool_input.title",
		}
		switch c.name {
		case "cursor":
			want[0] = "workspace_roots.0"
		case "cursor-native":
			want = append(want[1:], "workspace_roots.0")
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s: fields of the nested template (-want +got):\n%s", c.name, diff)
		}
		for _, kind := range templateKinds(t, c.name) {
			for _, field := range fields(t, c.name, kind) {
				if n := bytes.Count(run.payload(t, c.name, kind, field, "toolu_x"), []byte(m)); n != 1 {
					t.Errorf("%s %s %s: the payload holds the marker %d times, want once", c.name, kind, field, n)
				}
			}
		}
	}
	for _, path := range [][]string{{"absent"}, {"list"}, {"list", "1"}, {"text", "below"}} {
		if _, ok := place(map[string]any{"list": []any{"a"}, "text": "b"}, path, m); ok {
			t.Errorf("place accepts the path %q, which names no value", path)
		}
	}
}

// payload is the template with placeholders filled and the marker placed in field.
func (r *redactionRun) payload(t *testing.T, client, kind, field, id string) []byte {
	t.Helper()
	p := loadTemplates(t, client)[kind]
	repl := strings.NewReplacer("@CWD@", r.repo, "@COMMAND@", "git status", "@PATH@", filepath.Join(r.repo, "notes.txt"), "@ID@", id, "@SESSION@", "session-"+id)
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var filled map[string]any
	if err := json.Unmarshal([]byte(repl.Replace(string(raw))), &filled); err != nil {
		t.Fatal(err)
	}
	if _, ok := place(filled, strings.Split(field, "."), r.marker); !ok {
		t.Fatalf("%s %s has no field %s", client, kind, field)
	}
	if filled["hook_event_name"] == "beforeMCPExecution" {
		input, err := json.Marshal(filled["tool_input"])
		if err != nil {
			t.Fatal(err)
		}
		filled["tool_input"] = string(input)
	}
	out, err := json.Marshal(filled)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// cliCommands are the commands whose output redaction point R7 covers, except apply.
func cliCommands(r *redactionRun) [][]string {
	m := r.marker
	return [][]string{
		{"guard", "log"},
		{"guard", "log", "--json"},
		{"guard", "report"},
		{"guard", "report", "--format", "json"},
		{"guard", "explain", "--shell", "git status " + m},
		{"guard", "explain", "--read", "/srv/" + m},
		{"guard", "explain", "--mcp", "acme.create_issue", "--args", `{"title":"` + m + `"}`},
		{"guard", "explain", "--fetch", "https://example.com/?token=" + m},
		{"guard", "status"},
		{"guard", "status", "--json"},
		{"guard", "doctor"},
	}
}

// cli runs the commands and returns each output by name. A command that did not do its work
// (an exit other than 0, or 1 for the findings of status and doctor, or nothing printed) is a
// problem: an output that does not exist proves no redaction.
func (r *redactionRun) cli(t *testing.T, bin string, commands [][]string) map[string]string {
	t.Helper()
	m := r.marker
	outputs := map[string]string{}
	for _, args := range commands {
		code, out := r.exec(t, false, nil, bin, args...)
		name := strings.Join(args[:min(len(args), 3)], " ")
		ok := code == 0 || (code == 1 && (args[1] == "status" || args[1] == "doctor"))
		if !ok || strings.TrimSpace(out) == "" {
			r.problems = append(r.problems, fmt.Sprintf("secruna %s did not run (exit %d): %.300q", name, code, strings.ReplaceAll(out, m, "<marker>")))
		}
		outputs["secruna "+strings.ReplaceAll(strings.Join(args, " "), m, "<marker>")] = out
	}
	return outputs
}
