// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/model"
	scanrules "github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/classify"
)

// commandGoldenDir holds one directory per case: input files with flat names
// (cmdFile maps each to its discovered path), the scripts that may be
// followed, and expected.txt, one line per node in the projection of
// cmdProjectionLine.
const commandGoldenDir = "testdata/model_command"

// cmdFile is one input of a command case: src is the fixture file name.
type cmdFile struct {
	src, path, client, format string
	scope                     model.Scope
	settings                  bool
}

type cmdCase struct {
	name, unit, kind string
	files            []cmdFile
	// scripts maps a unit-relative path to the fixture the reader returns.
	scripts map[string]string
	// tracked are the tracked paths of the index; nil is no index.
	tracked []string
}

// commandCases cover every source_kind (acceptance criterion 4): the repo
// case has hook, helper, mcp_server, setup_script, script_line, gha_run and
// followed_script nodes, the user case profile_line, alias and notify.
func commandCases() []cmdCase {
	return []cmdCase{
		{
			name: "repo", unit: acmeRepo, kind: "repository",
			files: []cmdFile{
				{"claude-settings.json", ".claude/settings.json", "claude-code", "json", model.ScopeProject, true},
				{"mcp.json", ".mcp.json", "claude-code", "json", model.ScopeProject, false},
				{"cursor-environment.json", ".cursor/environment.json", "cursor", "json", model.ScopeProject, false},
				{"cursor-worktrees.json", ".cursor/worktrees.json", "cursor", "json", model.ScopeProject, false},
				{"package.json", "web/package.json", "generic", "json", model.ScopeProject, false},
				{"Makefile", "Makefile", "generic", "line", model.ScopeProject, false},
				{"ci.yml", ".github/workflows/ci.yml", "github-actions", "yaml", model.ScopeProject, false},
				{"broken.sh", "scripts/broken.sh", "generic", "line", model.ScopeProject, false},
			},
			scripts: map[string]string{
				".claude/hooks/check.sh":     "check.sh",
				".claude/hooks/fmt.sh":       "fmt.sh",
				".claude/hooks/untracked.sh": "check.sh",
				"scripts/token.sh":           "token.sh",
				"web/scripts/setup.sh":       "setup.sh",
			},
			tracked: []string{
				".claude/settings.json", ".mcp.json", ".cursor/environment.json", ".cursor/worktrees.json",
				"web/package.json", "Makefile", ".github/workflows/ci.yml", "scripts/broken.sh",
				".claude/hooks/check.sh", ".claude/hooks/fmt.sh", "scripts/token.sh", "web/scripts/setup.sh",
			},
		},
		{
			// Claude Code settings helpers (SCN-107): statusLine and
			// fileSuggestion of type command, one value per key of
			// claude_helper_keys; apiKeyHelper (SCN-102) and another type
			// give no node, a value that is not a string an Unknown one.
			name: "claude-helpers", unit: acmeRepo, kind: "repository",
			files: []cmdFile{
				{"claude-settings.json", ".claude/settings.json", "claude-code", "json", model.ScopeProject, true},
				{"claude-settings-local.json", ".claude/settings.local.json", "claude-code", "json", model.ScopeLocal, true},
			},
			scripts: map[string]string{"scripts/status.sh": "status.sh"},
			tracked: []string{".claude/settings.json", "scripts/status.sh"},
		},
		{
			name: "user", unit: "user", kind: "user",
			files: []cmdFile{
				{"zshrc", "~/.zshrc", "generic", "line", model.ScopeUser, false},
				{"codex-config.toml", "~/.codex/config.toml", "codex", "toml", model.ScopeUser, true},
			},
		},
	}
}

// trackedIndex returns the Tracked function of an index that lists paths.
func trackedIndex(paths []string) func(string) gitindex.Tracked {
	return func(p string) gitindex.Tracked {
		if slices.Contains(paths, p) {
			return gitindex.TrackedTrue
		}
		return gitindex.TrackedFalse
	}
}

func readCmdFixture(t *testing.T, c cmdCase, src string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(commandGoldenDir, c.name, src))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return data
}

func commandUnit(t *testing.T, c cmdCase) UnitInput {
	t.Helper()
	u := UnitInput{ID: c.unit, Kind: c.kind, OS: "linux", Mode: "local", Environment: "workstation"}
	if c.tracked != nil {
		u.Tracked = trackedIndex(c.tracked)
	}
	for _, f := range c.files {
		data := readCmdFixture(t, c, f.src)
		u.Files = append(u.Files, FileInput{
			Path: f.path, Client: f.client, Scope: f.scope, Format: f.format, Size: int64(len(data)),
			Settings: f.settings, Data: data,
		})
	}
	return u
}

// fileReader is the ReadFile of a test: it serves the given contents,
// returns at most limit+1 bytes as the engine's bounded reader does, and
// records every path asked for.
type fileReader struct {
	files map[string][]byte
	asked []string
}

var errNoFile = errors.New("no such file")

func (r *fileReader) read(p string, limit int64) ([]byte, error) {
	r.asked = append(r.asked, p)
	data, ok := r.files[p]
	if !ok {
		return nil, errNoFile
	}
	if int64(len(data)) > limit+1 {
		data = data[:limit+1]
	}
	return data, nil
}

func caseReader(t *testing.T, c cmdCase) *fileReader {
	t.Helper()
	r := &fileReader{files: map[string][]byte{}}
	for p, src := range c.scripts {
		r.files[p] = readCmdFixture(t, c, src)
	}
	return r
}

// upstreamNodes are the hook and mcp_server nodes of the unit, built by
// their producers as the engine does.
func upstreamNodes(t *testing.T, u UnitInput) []model.Node {
	t.Helper()
	nodes := ModelHooks(context.Background(), u).Nodes
	for _, f := range u.Files {
		if f.Path == ".mcp.json" {
			nodes = append(nodes, ModelMCPFile(context.Background(), u, f, testIDContext()).Nodes...)
		}
	}
	return nodes
}

func produceCommands(t *testing.T, u UnitInput, r *fileReader) Produced {
	t.Helper()
	return ModelCommands(context.Background(), u, CommandInput{Nodes: upstreamNodes(t, u), ReadFile: r.read})
}

// cmdShow renders a field value for the projection: ? for Unknown, - for null.
func cmdShow(v model.Value) string {
	switch v.Kind() {
	case model.KindUnknown:
		return "?"
	case model.KindNull:
		return "-"
	case model.KindBool:
		b, _ := v.Bool()
		return strconv.FormatBool(b)
	case model.KindInt:
		i, _ := v.Int()
		return strconv.FormatInt(i, 10)
	case model.KindString:
		s, _ := v.Str()
		return s
	case model.KindList, model.KindMap:
	}
	return v.String()
}

// cmdProjectionLine is the golden projection of one command node.
func cmdProjectionLine(t *testing.T, n model.Node) string {
	t.Helper()
	by := "-"
	if inv := field(t, n, "invoked_by"); inv.Kind() == model.KindMap {
		f, _ := inv.Get("file")
		ref, _ := inv.Get("source_ref")
		by = cmdShow(f) + "#" + cmdShow(ref)
	}
	return fmt.Sprintf("%s %s:%s ref=%s program=%s tracked=%s script=%s fallback=%s by=%s :: %s",
		cmdShow(field(t, n, "source_kind")), n.File, cmdShow(field(t, n, "line")), cmdShow(field(t, n, "source_ref")),
		cmdShow(field(t, n, "program")), cmdShow(field(t, n, "runs_tracked_script")), cmdShow(field(t, n, "script_path")),
		cmdShow(field(t, n, "parse_fallback")), by, cmdShow(field(t, n, "command_line")))
}

func projection(t *testing.T, p Produced) string {
	t.Helper()
	var b strings.Builder
	for _, n := range p.Nodes {
		if n.Kind != KindCommand {
			t.Errorf("node of kind %s, want only %s", n.Kind, KindCommand)
			continue
		}
		b.WriteString(cmdProjectionLine(t, n) + "\n")
	}
	for _, d := range p.Diagnostics {
		b.WriteString("diag " + string(d.Code) + " " + d.Path + "\n")
	}
	for _, u := range p.Unparsed {
		b.WriteString("unparsed " + u.Path + " " + strings.Join(u.Kinds, ",") + "\n")
	}
	return b.String()
}

// TestModelCommandGolden: the nodes of every source kind, with their lines,
// tracked-script resolution, followed scripts and parse fallback, match
// expected.txt (acceptance criteria 1, 3 and 4).
func TestModelCommandGolden(t *testing.T) {
	t.Parallel()
	for _, c := range commandCases() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := projection(t, produceCommands(t, commandUnit(t, c), caseReader(t, c)))
			want := string(readCmdFixture(t, c, "expected.txt"))
			if got != want {
				t.Errorf("projection differs from %s/expected.txt\n got:\n%s\nwant:\n%s", c.name, got, want)
			}
		})
	}
}

// TestClaudeHelperKeysOfDataList: every key of the embedded data list
// claude_helper_keys gives one helper node, so a list that yields nothing, or
// a key the producer skips, fails here instead of reading as "no helper".
func TestClaudeHelperKeysOfDataList(t *testing.T) {
	t.Parallel()
	keys := scanrules.BuiltinListValues("claude_helper_keys")
	if len(keys) == 0 {
		t.Fatal("claude_helper_keys is empty")
	}
	for _, key := range keys {
		doc, err := json.Marshal(map[string]string{key: "acme-helper " + key})
		if err != nil {
			t.Fatal(err)
		}
		u := UnitInput{
			ID: acmeRepo, Kind: "repository", OS: "linux", Mode: "local", Environment: "workstation",
			Files: []FileInput{{
				Path: ".claude/settings.json", Client: "claude-code", Scope: model.ScopeProject, Format: "json",
				Size: int64(len(doc)), Settings: true, Data: doc,
			}},
		}
		p := ModelCommands(context.Background(), u, CommandInput{})
		if len(p.Nodes) != 1 {
			t.Errorf("%s: %d command nodes, want 1", key, len(p.Nodes))
			continue
		}
		got := []string{
			cmdShow(field(t, p.Nodes[0], "source_kind")), cmdShow(field(t, p.Nodes[0], "source_ref")),
			cmdShow(field(t, p.Nodes[0], "command_line")),
		}
		if diff := cmp.Diff([]string{"helper", "/" + key, "acme-helper " + key}, got); diff != "" {
			t.Errorf("%s: helper node (-want +got):\n%s", key, diff)
		}
	}
}

// TestCommandSourceKindsCovered: the golden cases have a node of every
// source_kind of scan-engine §3.4 (acceptance criterion 4).
func TestCommandSourceKindsCovered(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, c := range commandCases() {
		for _, n := range produceCommands(t, commandUnit(t, c), caseReader(t, c)).Nodes {
			s, _ := field(t, n, "source_kind").Str()
			seen[s] = true
		}
	}
	for _, k := range []string{
		"hook", "helper", "mcp_server", "setup_script", "notify", "script_line", "profile_line", "alias",
		"gha_run", "followed_script",
	} {
		if !seen[k] {
			t.Errorf("no fixture yields a command node of source_kind %s", k)
		}
	}
}

// TestCommandNodeFields pins the full field set of one hook command node.
func TestCommandNodeFields(t *testing.T) {
	t.Parallel()
	c := commandCases()[0]
	p := produceCommands(t, commandUnit(t, c), caseReader(t, c))
	got, err := firstNode(t, p).Root().MarshalJSON()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	cl := classify.Classify("bash .claude/hooks/check.sh", classify.Scope{}, nil)
	want := `{"kind":"command","unit":"github.com/acme/app","file":".claude/settings.json","scope":"project",
	"client":"claude-code","git_tracked":true,"also_read_by":[],"privacy_restricted":false,
	"source_kind":"hook","source_ref":"line:7","line":7,"command_line":"bash .claude/hooks/check.sh",
	"program":"bash","subcommand":null,"tokens":["bash",".claude/hooks/check.sh"],
	"class":"` + string(cl.Class) + `","tags":["indirection"],
	"segments":[{"program":"bash","subcommand":null,"class":"` + string(cl.Class) + `","tags":["indirection"],"depth":0}],
	"parse_fallback":false,"runs_tracked_script":true,"script_path":".claude/hooks/check.sh","invoked_by":null}`
	if !reflect.DeepEqual(decodeAny(t, got), decodeAny(t, []byte(want))) {
		t.Errorf("hook command node\n got: %s\nwant: %s", got, want)
	}
}

// singleHookUnit runs one Claude Code hook command in a repository unit whose
// index lists tracked; the reader serves files.
func singleHookUnit(command string, tracked func(string) gitindex.Tracked) UnitInput {
	return handlerUnit([]any{map[string]any{"type": "command", "command": command}}, tracked)
}

// commandHookUnit runs one Claude Code hook command handler per command.
func commandHookUnit(tracked func(string) gitindex.Tracked, commands ...string) UnitInput {
	handlers := make([]any, len(commands))
	for i, c := range commands {
		handlers[i] = map[string]any{"type": "command", "command": c}
	}
	return handlerUnit(handlers, tracked)
}

// handlerUnit is a repository unit whose Claude Code settings hold handlers
// under one PreToolUse entry.
func handlerUnit(handlers []any, tracked func(string) gitindex.Tracked) UnitInput {
	doc, _ := json.Marshal(map[string]any{"hooks": map[string]any{"PreToolUse": []any{
		map[string]any{"matcher": "Bash", "hooks": handlers},
	}}})
	return UnitInput{
		ID: acmeRepo, Kind: "repository", OS: "linux", Mode: "local", Environment: "workstation", Tracked: tracked,
		Files: []FileInput{{
			Path: ".claude/settings.json", Client: "claude-code", Scope: model.ScopeProject, Format: "json",
			Size: int64(len(doc)), Settings: true, Data: doc,
		}},
	}
}

func numberedScript(lines int) []byte {
	var b bytes.Buffer
	for i := 1; i <= lines; i++ {
		fmt.Fprintf(&b, "echo line %d\n", i)
	}
	return b.Bytes()
}

// firstNode is the first node of p; the test fails when there is none.
func firstNode(t *testing.T, p Produced) model.Node {
	t.Helper()
	if len(p.Nodes) == 0 {
		t.Fatal("no command node")
	}
	return p.Nodes[0]
}

func followedOf(t *testing.T, p Produced) []model.Node {
	t.Helper()
	var out []model.Node
	for _, n := range p.Nodes {
		if s, _ := field(t, n, "source_kind").Str(); s == "followed_script" {
			out = append(out, n)
		}
	}
	return out
}

// TestCommandFollowFirst200Lines: a hook running a tracked script of 250
// lines is followed for lines 1 to 200; line 201 yields no node (acceptance
// criteria 1 and 2).
func TestCommandFollowFirst200Lines(t *testing.T) {
	t.Parallel()
	const script = ".claude/hooks/check.sh"
	u := singleHookUnit("bash "+script, trackedIndex([]string{script}))
	r := &fileReader{files: map[string][]byte{script: numberedScript(250)}}
	p := produceCommands(t, u, r)
	hook := firstNode(t, p)
	if s, _ := field(t, hook, "source_kind").Str(); s != "hook" {
		t.Fatalf("first node has source_kind %s, want hook", s)
	}
	if b, ok := field(t, hook, "runs_tracked_script").Bool(); !ok || !b {
		t.Fatalf("runs_tracked_script = %v, want true", field(t, hook, "runs_tracked_script"))
	}
	followed := followedOf(t, p)
	if len(followed) != MaxFollowLines {
		t.Fatalf("%d followed_script nodes, want %d", len(followed), MaxFollowLines)
	}
	for i, n := range followed {
		line, _ := field(t, n, "line").Int()
		if line != int64(i+1) || n.File != script {
			t.Fatalf("followed node %d is %s:%d, want %s:%d", i, n.File, line, script, i+1)
		}
		inv := field(t, n, "invoked_by")
		if k, _ := inv.Get("source_kind"); cmdShow(k) != "hook" {
			t.Fatalf("followed node %d invoked_by %v, want the hook", i, inv)
		}
		if strings.Contains(cmdShow(field(t, n, "command_line")), "line 201") {
			t.Fatal("line 201 produced a node")
		}
	}
}

// TestCommandFollowSizeLimit: a script of 512 KiB is followed, one byte more
// is not and is recorded as unparsed for command (§3.2).
func TestCommandFollowSizeLimit(t *testing.T) {
	t.Parallel()
	const script = "scripts/big.sh"
	for _, size := range []int{MaxFollowBytes, MaxFollowBytes + 1} {
		data := bytes.Repeat([]byte("#"), size-1)
		data = append([]byte("echo a\n"), append(data[7:], '\n')...)
		u := singleHookUnit("bash "+script, trackedIndex([]string{script}))
		p := produceCommands(t, u, &fileReader{files: map[string][]byte{script: data}})
		followed := len(followedOf(t, p))
		unparsed := slices.ContainsFunc(p.Unparsed, func(x Unparsed) bool {
			return x.Path == script && slices.Equal(x.Kinds, []string{KindCommand})
		})
		if size <= MaxFollowBytes && (followed != 1 || unparsed) {
			t.Errorf("size %d: %d followed, unparsed %v; want 1 and false", size, followed, unparsed)
		}
		if size > MaxFollowBytes && (followed != 0 || !unparsed) {
			t.Errorf("size %d: %d followed, unparsed %v; want 0 and true", size, followed, unparsed)
		}
	}
}

// TestCommandNotFollowed: a script outside the unit root, an absolute path
// and an untracked script are not followed and never read (criterion 3).
func TestCommandNotFollowed(t *testing.T) {
	t.Parallel()
	for _, cmd := range []string{
		"bash ../shared/outside.sh", "bash /usr/local/bin/check.sh", "bash .claude/hooks/untracked.sh",
		"./.claude/hooks/../../../outside.sh", "python3 -c 'print(1)'",
	} {
		assertNotFollowed(t, cmd, trackedIndex([]string{".claude/settings.json"}))
	}
}

// TestCommandOutsideRootNotFollowedEvenIfTracked: an index that answers
// tracked for every path does not make a script outside the unit root
// followed; only the root check refuses it (criterion 3).
func TestCommandOutsideRootNotFollowedEvenIfTracked(t *testing.T) {
	t.Parallel()
	all := func(string) gitindex.Tracked { return gitindex.TrackedTrue }
	for _, cmd := range []string{
		"bash ../shared/outside.sh", "bash /usr/local/bin/check.sh", "./.claude/hooks/../../../outside.sh",
		"bash ~/bin/check.sh", "bash $CLAUDE_PROJECT_DIR/../outside.sh",
	} {
		assertNotFollowed(t, cmd, all)
	}
}

// assertNotFollowed checks that the hook running cmd has runs_tracked_script
// false and that nothing is read or followed.
func assertNotFollowed(t *testing.T, cmd string, tracked func(string) gitindex.Tracked) {
	t.Helper()
	r := &fileReader{files: map[string][]byte{
		"../shared/outside.sh": []byte("echo x\n"), ".claude/hooks/untracked.sh": []byte("echo x\n"),
		"../outside.sh": []byte("echo x\n"), "/usr/local/bin/check.sh": []byte("echo x\n"),
	}}
	p := produceCommands(t, singleHookUnit(cmd, tracked), r)
	if b, ok := field(t, firstNode(t, p), "runs_tracked_script").Bool(); !ok || b {
		t.Errorf("%q: runs_tracked_script = %v, want false", cmd, field(t, firstNode(t, p), "runs_tracked_script"))
	}
	if len(followedOf(t, p)) != 0 || len(r.asked) != 0 {
		t.Errorf("%q: followed %d nodes, read %v; want none", cmd, len(followedOf(t, p)), r.asked)
	}
}

// TestCommandHookUnknownHandlerType: a hook handler whose type is not a
// string still yields a hook command node, with Unknown fields and
// parse_fallback set, and nothing is followed; a known other type (http)
// yields none.
func TestCommandHookUnknownHandlerType(t *testing.T) {
	t.Parallel()
	const script = ".claude/hooks/check.sh"
	u := handlerUnit([]any{
		map[string]any{"type": 42, "command": "bash " + script},
		map[string]any{"type": "http", "url": "https://hooks.example.com"},
	}, trackedIndex([]string{script}))
	r := &fileReader{files: map[string][]byte{script: []byte("echo x\n")}}
	p := produceCommands(t, u, r)
	if len(p.Nodes) != 1 {
		t.Fatalf("%d command nodes, want 1 (the Unknown-type handler only)", len(p.Nodes))
	}
	n := p.Nodes[0]
	if s := cmdShow(field(t, n, "source_kind")); s != cmdHook {
		t.Errorf("source_kind = %s, want hook", s)
	}
	for _, k := range []string{"command_line", "program", "tokens", "segments", "runs_tracked_script"} {
		if v := field(t, n, k); !v.IsUnknown() {
			t.Errorf("%s = %v, want Unknown", k, v)
		}
	}
	if b, _ := field(t, n, "parse_fallback").Bool(); !b {
		t.Error("parse_fallback is false for a handler of unknown type")
	}
	if len(r.asked) != 0 {
		t.Errorf("read %v; want nothing", r.asked)
	}
}

// TestCommandFollowOncePerScript: several commands running the same tracked
// script read and follow it once, linked to the first invoker; the other
// invokers keep runs_tracked_script and script_path.
func TestCommandFollowOncePerScript(t *testing.T) {
	t.Parallel()
	const script = ".claude/hooks/check.sh"
	u := commandHookUnit(trackedIndex([]string{script}), "bash "+script, "sh "+script, "./"+script)
	r := &fileReader{files: map[string][]byte{script: numberedScript(3)}}
	p := produceCommands(t, u, r)
	if diff := cmp.Diff([]string{script}, r.asked); diff != "" {
		t.Errorf("reads (-want +got):\n%s", diff)
	}
	followed := followedOf(t, p)
	if len(followed) != 3 {
		t.Fatalf("%d followed nodes, want 3", len(followed))
	}
	for _, n := range followed {
		if ref, _ := field(t, n, "invoked_by").Get("source_ref"); cmdShow(ref) != cmdShow(field(t, p.Nodes[0], "source_ref")) {
			t.Errorf("followed node invoked_by %s, want the first hook", cmdShow(ref))
		}
	}
	hooks := 0
	for _, n := range p.Nodes {
		if cmdShow(field(t, n, "source_kind")) != cmdHook {
			continue
		}
		hooks++
		if b, ok := field(t, n, "runs_tracked_script").Bool(); !ok || !b || cmdShow(field(t, n, "script_path")) != script {
			t.Errorf("hook %s: runs_tracked_script %v, script_path %s", cmdShow(field(t, n, "command_line")),
				field(t, n, "runs_tracked_script"), cmdShow(field(t, n, "script_path")))
		}
	}
	if hooks != 3 {
		t.Errorf("%d hook nodes, want 3", hooks)
	}
}

// TestCommandFollowScriptCap: at most MaxFollowScripts distinct scripts are
// followed per unit; each further script is not read and is recorded
// unparsed for command, so its rules are not assessed.
func TestCommandFollowScriptCap(t *testing.T) {
	t.Parallel()
	var cmds, paths []string
	files := map[string][]byte{}
	for i := 0; i <= MaxFollowScripts; i++ {
		p := fmt.Sprintf("scripts/s%03d.sh", i)
		cmds, paths = append(cmds, "bash "+p), append(paths, p)
		files[p] = []byte("echo x\n")
	}
	r := &fileReader{files: files}
	p := produceCommands(t, commandHookUnit(trackedIndex(paths), cmds...), r)
	if diff := cmp.Diff(paths[:MaxFollowScripts], r.asked); diff != "" {
		t.Errorf("reads (-want +got):\n%s", diff)
	}
	if got := len(followedOf(t, p)); got != MaxFollowScripts {
		t.Errorf("%d followed nodes, want %d", got, MaxFollowScripts)
	}
	want := []Unparsed{{Unit: acmeRepo, Path: paths[MaxFollowScripts], Kinds: []string{KindCommand}}}
	if diff := cmp.Diff(want, p.Unparsed); diff != "" {
		t.Errorf("unparsed (-want +got):\n%s", diff)
	}
}

// TestCommandUnknownIndex: with no index, or an index that cannot answer,
// runs_tracked_script is Unknown and nothing is followed (criterion 5).
func TestCommandUnknownIndex(t *testing.T) {
	t.Parallel()
	const script = ".claude/hooks/check.sh"
	for name, tracked := range map[string]func(string) gitindex.Tracked{
		"no index":      nil,
		"index unknown": func(string) gitindex.Tracked { return gitindex.TrackedUnknown },
	} {
		r := &fileReader{files: map[string][]byte{script: []byte("echo x\n")}}
		p := produceCommands(t, singleHookUnit("bash "+script, tracked), r)
		if v := field(t, firstNode(t, p), "runs_tracked_script"); !v.IsUnknown() {
			t.Errorf("%s: runs_tracked_script = %v, want Unknown", name, v)
		}
		if len(followedOf(t, p)) != 0 || len(r.asked) != 0 {
			t.Errorf("%s: followed %d nodes, read %v; want none", name, len(followedOf(t, p)), r.asked)
		}
	}
}

// TestCommandUnparsableIsUnknown: a command line that does not parse has
// Unknown program, tokens and segments and is marked parse_fallback; a
// dynamic script path is Unknown, never false.
func TestCommandUnparsableIsUnknown(t *testing.T) {
	t.Parallel()
	p := produceCommands(t, singleHookUnit("if then (", nil), &fileReader{})
	n := firstNode(t, p)
	for _, k := range []string{"program", "tokens", "segments", "runs_tracked_script"} {
		if v := field(t, n, k); !v.IsUnknown() {
			t.Errorf("%s = %v, want Unknown", k, v)
		}
	}
	if b, _ := field(t, n, "parse_fallback").Bool(); !b {
		t.Error("parse_fallback is false for a command that does not parse")
	}
	p = produceCommands(t, singleHookUnit("bash $SCRIPTS/check.sh", trackedIndex(nil)), &fileReader{})
	if v := field(t, firstNode(t, p), "runs_tracked_script"); !v.IsUnknown() {
		t.Errorf("dynamic path: runs_tracked_script = %v, want Unknown", v)
	}
}

// TestCommandSecretRedacted: a secret in a command line appears nowhere in
// the rendered model.
func TestCommandSecretRedacted(t *testing.T) {
	t.Parallel()
	u := singleHookUnit("curl -H 'Authorization: token "+syntheticSecret+"' https://api.example.com", nil)
	got := renderProduced(t, produceCommands(t, u, &fileReader{}))
	if bytes.Contains(got, []byte(syntheticSecret)) {
		t.Fatalf("rendered model contains the secret: %s", got)
	}
}

// FuzzCommandFollow: any followed script content yields followed nodes on
// at most MaxFollowLines distinct lines, all within the first MaxFollowLines
// lines. One line may hold several commands (`a; b`), so the node count
// itself is not bounded by MaxFollowLines (scan-engine §3.2 caps lines).
func FuzzCommandFollow(f *testing.F) {
	f.Add([]byte("echo a\n"))
	f.Add(numberedScript(MaxFollowLines + 5))
	f.Add([]byte("if then (\n\r\n\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		const script = "s.sh"
		u := singleHookUnit("bash "+script, trackedIndex([]string{script}))
		p := ModelCommands(context.Background(), u, CommandInput{
			Nodes: ModelHooks(context.Background(), u).Nodes, ReadFile: (&fileReader{files: map[string][]byte{script: data}}).read,
		})
		lines := map[int64]bool{}
		for _, n := range followedOf(t, p) {
			l, _ := field(t, n, "line").Int()
			if l < 1 || l > MaxFollowLines {
				t.Fatalf("followed node on line %d", l)
			}
			lines[l] = true
		}
		if len(lines) > MaxFollowLines {
			t.Fatalf("followed nodes on %d lines", len(lines))
		}
	})
}

func TestCommandInterpreterOptions(t *testing.T) {
	t.Parallel()
	const script = ".claude/hooks/check.sh"
	for _, tc := range []struct {
		prefix string
		follow bool
	}{
		{"bash -e", true},
		{"bash -p", true},
		{"bash -m", true},
		{"sh -e", true},
		{"sh -p", true},
		{"sh -m", true},
		{"bash -em", true},
		{"bash -c", false},
		{"sh -c", false},
		{"bash -ec", false},
		{"python -c", false},
		{"python3 -m", false},
		{"node -e", false},
		{"node -p", false},
		{"node --eval", false},
		{"node --print", false},
		{"bun -e", false},
		{"bun -p", false},
		{"python3 -u", true},
		{"node --", true},
		{"deno run", true},
		{"deno eval", false},
		{"bun run", true},
		{"bash -o pipefail", true},
		{"bash -eo pipefail", true},
		{"bash -euo pipefail", true},
		{"bash +e", true},
		{"bash -O extglob --rcfile ci.rc", true},
		{"bash --init-file=ci.rc", true},
		{"bash -o pipefail -c", false},
		{"bash -s", false},
		{"bash -", true},
		{"python3 -W ignore", true},
		{"python3 -Wignore", true},
		{"python3 -uX dev", true},
		{"python3 --check-hash-based-pycs never", true},
		{"python3 -uc", false},
		{"python3 -Im", false},
		{"python3 -", false},
		{"node --require ./hook.js", true},
		{"node -r ./hook.js --import ./esm.mjs", true},
		{"node --require=./hook.js", true},
		{"node --env-file .env.ci", true},
		{"node -pe", false},
		{"node --eval=1", false},
		{"node -", false},
		{"deno run --config deno.json --import-map map.json -A", true},
		{"bun --preload ./setup.ts run", true},
		{"source", true},
		{".", true},
		{"source --", true},
	} {
		t.Run(tc.prefix, func(t *testing.T) {
			r := &fileReader{files: map[string][]byte{script: []byte("echo checked\n")}}
			p := produceCommands(t, singleHookUnit(tc.prefix+" "+script, trackedIndex([]string{script})), r)
			n := firstNode(t, p)
			if v, ok := field(t, n, "runs_tracked_script").Bool(); !ok || v != tc.follow {
				t.Errorf("runs_tracked_script = %v, want %v", field(t, n, "runs_tracked_script"), tc.follow)
			}
			var wantReads []string
			if tc.follow {
				wantReads = []string{script}
				if got := cmdShow(field(t, n, "script_path")); got != script {
					t.Errorf("script_path = %q, want %q", got, script)
				}
			}
			if diff := cmp.Diff(wantReads, r.asked); diff != "" {
				t.Errorf("reads (-want +got):\n%s", diff)
			}
			if got := len(followedOf(t, p)); (got == 1) != tc.follow {
				t.Errorf("followed nodes = %d, follow = %v", got, tc.follow)
			}
		})
	}
}

func TestCommandFollowOneLevel(t *testing.T) {
	t.Parallel()
	for _, nested := range []string{"s.sh", "other.sh"} {
		t.Run(nested, func(t *testing.T) {
			u := singleHookUnit("bash s.sh", trackedIndex([]string{"s.sh", "other.sh"}))
			reads := 0
			p := ModelCommands(context.Background(), u, CommandInput{
				Nodes: upstreamNodes(t, u),
				ReadFile: func(p string, _ int64) ([]byte, error) {
					reads++
					if reads > 1 || p != "s.sh" {
						t.Fatal("attempted to follow beyond one level")
					}
					return []byte("bash " + nested + "\n"), nil
				},
			})
			followed := followedOf(t, p)
			if reads != 1 || len(followed) != 1 {
				t.Fatalf("reads = %d, followed nodes = %d; want 1 each", reads, len(followed))
			}
			if b, ok := field(t, followed[0], "runs_tracked_script").Bool(); !ok || !b {
				t.Error("nested invocation must still be identified as tracked")
			}
			by := field(t, followed[0], "invoked_by")
			if v, _ := by.Get("source_kind"); cmdShow(v) != cmdHook {
				t.Error("followed node must link to the hook")
			}
		})
	}
}

func TestCommandFollowSymlink(t *testing.T) {
	t.Parallel()
	const script = "s.sh"
	for _, link := range []string{"outside", "inside", "none"} {
		t.Run(link, func(t *testing.T) {
			u := singleHookUnit("bash "+script, trackedIndex([]string{script}))
			u.Files = append(u.Files, FileInput{Path: script, Symlink: link})
			r := &fileReader{files: map[string][]byte{script: []byte("echo checked\n")}}
			p := produceCommands(t, u, r)
			want := link != "outside"
			if b, ok := field(t, firstNode(t, p), "runs_tracked_script").Bool(); !ok || b != want {
				t.Errorf("runs_tracked_script = %v, want %v", field(t, firstNode(t, p), "runs_tracked_script"), want)
			}
			if want {
				if len(r.asked) != 1 || len(followedOf(t, p)) != 1 {
					t.Error("in-root script was not followed")
				}
			} else if len(r.asked) != 0 || len(followedOf(t, p)) != 0 {
				t.Error("outside-root symlink was read or followed")
			}
		})
	}
	t.Run("reader refuses unresolved link", func(t *testing.T) {
		u := singleHookUnit("bash "+script, trackedIndex([]string{script}))
		reads := 0
		p := ModelCommands(context.Background(), u, CommandInput{
			Nodes: upstreamNodes(t, u), ReadFile: func(string, int64) ([]byte, error) {
				reads++
				return nil, errors.New("symlink outside root")
			},
		})
		if reads != 1 || len(followedOf(t, p)) != 0 {
			t.Error("reader refusal must produce no followed nodes")
		}
		want := []Unparsed{{Unit: u.ID, Path: script, Kinds: []string{KindCommand}}}
		if diff := cmp.Diff(want, p.Unparsed); diff != "" {
			t.Errorf("unparsed (-want +got):\n%s", diff)
		}
	})
}

func TestCommandRawSourceSecrets(t *testing.T) {
	t.Parallel()
	// Synthetic marker expanded in memory only; never execute this text.
	command := syntheticSecret + " " + syntheticSecret
	for _, tc := range []struct {
		kind, path, client, format, text string
		scope                            model.Scope
		settings                         bool
	}{
		{cmdScript, "s.sh", "generic", "line", command, model.ScopeProject, false},
		{cmdProfile, "~/.zshrc", "generic", "line", command, model.ScopeUser, false},
		{cmdAlias, "~/.zshrc", "generic", "line", "alias acme='" + command + "'", model.ScopeUser, false},
		{cmdGHA, ".github/workflows/ci.yml", "github-actions", "yaml", "jobs:\n  check:\n    steps:\n      - run: " + command, model.ScopeProject, false},
		{cmdSetup, ".cursor/environment.json", "cursor", "json", `{"install":"` + command + `"}`, model.ScopeProject, false},
		{cmdHelper, ".claude/settings.json", "claude-code", "json", `{"statusLine":{"command":"` + command + `"}}`, model.ScopeProject, true},
		{cmdFollowed, "s.sh", "generic", "line", command, model.ScopeProject, false},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			u := UnitInput{ID: acmeRepo, Kind: "repository", Files: []FileInput{{
				Path: tc.path, Client: tc.client, Format: tc.format, Scope: tc.scope,
				Settings: tc.settings, Data: []byte(tc.text),
			}}}
			r := &fileReader{}
			if tc.kind == cmdFollowed {
				u = singleHookUnit("bash s.sh", trackedIndex([]string{"s.sh"}))
				r.files = map[string][]byte{"s.sh": []byte(tc.text)}
			}
			p := produceCommands(t, u, r)
			matched := 0
			for _, n := range p.Nodes {
				if cmdShow(field(t, n, "source_kind")) != tc.kind {
					continue
				}
				matched++
				values := []model.Value{field(t, n, "command_line"), field(t, n, "program")}
				tokens := field(t, n, "tokens").Items()
				segments := field(t, n, "segments").Items()
				if len(tokens) != 2 || len(segments) != 1 {
					t.Fatal("expected two tokens and one parsed segment")
				}
				values = append(values, tokens...)
				program, _ := segments[0].Get("program")
				values = append(values, program)
				for i, v := range values {
					if _, ok := v.Secret(); !ok {
						t.Errorf("value %d is not a secret probe", i)
					}
				}
			}
			if matched != 1 {
				t.Errorf("matched %d nodes, want 1", matched)
			}
			if bytes.Contains(renderProduced(t, p), []byte(syntheticSecret)) {
				t.Error("rendered model contains synthetic secret")
			}
		})
	}
}

// TestCommandGHARunEveryCommandOwned: every command of every run: block is
// emitted once, under the job and step it comes from, for folded scalars,
// line continuations, heredocs, scripts that fall back to lines and flow
// style steps that share one source line.
func TestCommandGHARunEveryCommandOwned(t *testing.T) {
	t.Parallel()
	const wf = "on: push\n" +
		"jobs:\n" +
		"  folded:\n" +
		"    steps:\n" +
		"      - run: >\n" +
		"          codex exec\n" +
		"          --dangerously-bypass-approvals-and-sandbox\n" +
		"  continued:\n" +
		"    steps:\n" +
		"      - run: |\n" +
		"          claude \\\n" +
		"            --dangerously-skip-permissions\n" +
		"          echo done\n" +
		"  heredoc:\n" +
		"    steps:\n" +
		"      - run: |\n" +
		"          cat <<EOF > out.txt\n" +
		"          body\n" +
		"          EOF\n" +
		"          echo after\n" +
		"  fallback:\n" +
		"    steps:\n" +
		"      - run: |\n" +
		"          echo one\n" +
		"          if then (\n" +
		"  flow: {steps: [{run: echo first}, {run: echo second}]}\n" +
		"  flow2: {steps: [{run: echo third}]}\n"
	u := UnitInput{ID: acmeRepo, Kind: "repository", Files: []FileInput{{
		Path: ".github/workflows/ci.yml", Client: "github-actions", Format: "yaml",
		Scope: model.ScopeProject, Data: []byte(wf),
	}}}
	p := produceCommands(t, u, &fileReader{})
	got := map[string][]string{}
	for _, n := range p.Nodes {
		if cmdShow(field(t, n, "source_kind")) != cmdGHA {
			continue
		}
		key := cmdShow(field(t, n, "job")) + "/" + cmdShow(field(t, n, "index"))
		got[key] = append(got[key], cmdShow(field(t, n, "command_line")))
	}
	want := map[string]int{
		"folded/0": 1, "continued/0": 2, "heredoc/0": 2, "fallback/0": 2,
		"flow/0": 1, "flow/1": 1, "flow2/0": 1,
	}
	for key, count := range want {
		if len(got[key]) != count {
			t.Errorf("%s: commands %q, want %d", key, got[key], count)
		}
	}
	if len(got) != len(want) {
		t.Errorf("command owners %v, want exactly %v", got, want)
	}
	for key, texts := range map[string]string{"flow/0": "first", "flow/1": "second", "flow2/0": "third"} {
		if len(got[key]) != 1 || !strings.Contains(got[key][0], texts) {
			t.Errorf("%s: commands %q, want the %q command", key, got[key], texts)
		}
	}
}

// TestCommandSourceLine: every command node that is anchored by its line
// (scan-engine §5.5) keeps that line in source_line: an alias the whole
// profile line it came from, while command_line stays the alias body that
// rules evaluate; a profile, script or followed line its own text. Each
// secret of the line is <secret>, and the rest of the line stays. Other
// command nodes carry no source_line.
func TestCommandSourceLine(t *testing.T) {
	t.Parallel()
	const (
		line   = "alias cc='claude --dangerously-skip-permissions' g='gemini --yolo'"
		hidden = "codex --token <secret> exec "
	)
	masked := "codex --token " + strings.Join([]string{"gh", "p_", "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx"}, "") + " exec "
	script := FileInput{Path: "run.sh", Client: "generic", Format: "line", Scope: model.ScopeProject, Data: []byte("bash next.sh\n" + masked + "a\n" + masked + "b\n")}
	for _, c := range []struct {
		name string
		u    UnitInput
		want []string // "<source_kind> <command_line> | <source_line>"
	}{
		{
			"user",
			UnitInput{ID: "user", Kind: "user", Files: []FileInput{
				{Path: "~/.zshrc", Client: "generic", Format: "line", Scope: model.ScopeUser, Data: []byte("export EDITOR=vim\n" + line + "\n")},
				{Path: "~/.codex/config.toml", Client: "codex", Format: "toml", Scope: model.ScopeUser, Settings: true, Data: []byte("notify = [\"say\", \"done\"]\n")},
			}},
			[]string{
				"profile_line export EDITOR=vim | export EDITOR=vim",
				"alias claude --dangerously-skip-permissions | " + line,
				"alias gemini --yolo | " + line,
				"notify say done | -",
			},
		},
		{
			"repository",
			UnitInput{ID: acmeRepo, Kind: "repository", Tracked: trackedIndex([]string{"next.sh"}), Files: []FileInput{script}},
			[]string{
				"script_line bash next.sh | bash next.sh",
				"followed_script <secret:github_token> | " + hidden + "c",
				"script_line <secret:github_token> | " + hidden + "a",
				"script_line <secret:github_token> | " + hidden + "b",
			},
		},
	} {
		p := ModelCommands(t.Context(), c.u, CommandInput{ReadFile: func(string, int64) ([]byte, error) {
			return []byte(masked + "c\n"), nil
		}})
		var got []string
		for _, n := range p.Nodes {
			src, st := n.Root().Get("source_line")
			if (st == model.StatusAbsent) != (src.Kind() == model.KindNull) {
				t.Errorf("%s: source_line status = %v for %q", c.name, st, cmdShow(src))
			}
			got = append(got, cmdShow(field(t, n, "source_kind"))+" "+cmdShow(field(t, n, "command_line"))+" | "+cmdShow(src))
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: nodes =\n%q, want\n%q", c.name, got, c.want)
		}
	}
}

// TestCommandContainerFiles: devcontainer.json and compose files yield
// script_line nodes. A devcontainer command runs in the workspace folder, the
// parent of .devcontainer; a file that does not parse is recorded unparsed.
func TestCommandContainerFiles(t *testing.T) {
	t.Parallel()
	u := UnitInput{ID: acmeRepo, Kind: "repository", Tracked: trackedIndex([]string{"web/setup.sh"}), Files: []FileInput{
		{Path: "web/.devcontainer/devcontainer.json", Client: "generic", Format: "json", Scope: model.ScopeProject, Data: []byte(`{"postCreateCommand": "bash setup.sh"}`)},
		{Path: "docker-compose.dev.yml", Client: "generic", Format: "yaml", Scope: model.ScopeProject, Data: []byte("services:\n  a:\n    command: claude --yolo\n")},
		{Path: ".devcontainer/devcontainer.json", Client: "generic", Format: "json", Scope: model.ScopeProject, Data: []byte(`{"postCreateCommand": `)},
		{Path: "compose.yaml", Client: "generic", Format: "yaml", Scope: model.ScopeProject, Data: []byte("services: [\n")},
	}}
	p := ModelCommands(t.Context(), u, CommandInput{ReadFile: func(string, int64) ([]byte, error) { return []byte("npm ci\n"), nil }})
	var got, unparsed []string
	for _, n := range p.Nodes {
		got = append(got, cmdShow(field(t, n, "source_kind"))+" "+n.File+" "+cmdShow(field(t, n, "command_line")))
	}
	for _, x := range p.Unparsed {
		unparsed = append(unparsed, x.Path)
	}
	if want := []string{
		"script_line web/.devcontainer/devcontainer.json bash setup.sh", "followed_script web/setup.sh npm ci",
		"script_line docker-compose.dev.yml claude --yolo",
	}; !slices.Equal(got, want) {
		t.Errorf("nodes = %q, want %q", got, want)
	}
	if want := []string{".devcontainer/devcontainer.json", "compose.yaml"}; !slices.Equal(unparsed, want) {
		t.Errorf("unparsed = %q, want %q", unparsed, want)
	}
}

// commandAt is the first command node of kind whose command line is text.
func commandAt(t *testing.T, p Produced, kind, text string) model.Node {
	t.Helper()
	for _, n := range p.Nodes {
		if cmdShow(field(t, n, "source_kind")) == kind && cmdShow(field(t, n, "command_line")) == text {
			return n
		}
	}
	t.Fatalf("no %s node for %q", kind, text)
	return model.Node{}
}

// TestCommandSourceOptions: source with an option, or without a file, names
// no script and nothing is followed.
func TestCommandSourceOptions(t *testing.T) {
	t.Parallel()
	for _, cmd := range []string{"source", ". --", "source -p lib s.sh"} {
		r := &fileReader{files: map[string][]byte{"s.sh": []byte("echo x\n")}}
		p := produceCommands(t, singleHookUnit(cmd, trackedIndex([]string{"s.sh", "lib"})), r)
		if v, ok := field(t, firstNode(t, p), "runs_tracked_script").Bool(); (ok && v) || len(r.asked) != 0 {
			t.Errorf("%q: runs_tracked_script = %v, read %v; want no tracked script", cmd,
				field(t, firstNode(t, p), "runs_tracked_script"), r.asked)
		}
	}
}

// TestCommandGHAWorkingDirectory: a relative script of a run: step resolves
// from the working directory of the step, the job defaults or the workflow
// defaults, in that order; one with an expression makes it Unknown.
func TestCommandGHAWorkingDirectory(t *testing.T) {
	t.Parallel()
	const wf = "on: push\n" +
		"defaults: {run: {working-directory: flow}}\n" +
		"jobs:\n" +
		"  a:\n" +
		"    defaults: {run: {working-directory: ./job/}}\n" +
		"    steps:\n" +
		"      - run: bash one.sh\n" +
		"        working-directory: step\n" +
		"      - run: bash two.sh\n" +
		"      - run: bash three.sh\n" +
		"        working-directory: ${{ matrix.dir }}\n" +
		"      - run: bash $GITHUB_WORKSPACE/four.sh\n" +
		"        working-directory: ${{ matrix.dir }}\n" +
		"      - run: bash five.sh\n" +
		"        working-directory: ${{ github.workspace }}/ws\n" +
		"      - run: bash six.sh\n" +
		"        working-directory: ../other\n" +
		"      - run: bash seven.sh\n" +
		"        working-directory: /opt\n" +
		"  b:\n" +
		"    steps:\n" +
		"      - run: bash eight.sh\n"
	u := UnitInput{
		ID: acmeRepo, Kind: "repository",
		Tracked: trackedIndex([]string{
			"step/one.sh", "job/two.sh", "three.sh", "four.sh", "ws/five.sh", "six.sh", "seven.sh", "flow/eight.sh",
		}),
		Files: []FileInput{{
			Path: ".github/workflows/ci.yml", Client: "github-actions", Format: "yaml",
			Scope: model.ScopeProject, Data: []byte(wf),
		}},
	}
	p := produceCommands(t, u, &fileReader{})
	for cmd, want := range map[string][2]string{
		"bash one.sh":                    {"true", "step/one.sh"},
		"bash two.sh":                    {"true", "job/two.sh"},
		"bash three.sh":                  {"?", "-"},
		"bash $GITHUB_WORKSPACE/four.sh": {"true", "four.sh"},
		"bash five.sh":                   {"true", "ws/five.sh"},
		"bash six.sh":                    {"false", "-"},
		"bash seven.sh":                  {"false", "-"},
		"bash eight.sh":                  {"true", "flow/eight.sh"},
	} {
		n := commandAt(t, p, cmdGHA, cmd)
		got := [2]string{cmdShow(field(t, n, "runs_tracked_script")), cmdShow(field(t, n, "script_path"))}
		if got != want {
			t.Errorf("%q: tracked, script = %v, want %v", cmd, got, want)
		}
	}
}

// TestCommandMCPCwd: a relative script of an MCP command line resolves from
// the cwd of the entry; a cwd that is not known makes it Unknown.
func TestCommandMCPCwd(t *testing.T) {
	t.Parallel()
	for cwd, want := range map[string][2]string{
		`"tools"`:                    {"true", "tools/server.js"},
		`"${workspaceFolder}/tools"`: {"true", "tools/server.js"},
		`"${workspaceFolder}"`:       {"false", "server.js"},
		`"$TOOLS"`:                   {"?", "-"},
		`7`:                          {"?", "-"},
	} {
		doc := `{"mcpServers":{"files":{"command":"node","args":["server.js"],"cwd":` + cwd + `}}}`
		u := UnitInput{ID: acmeRepo, Kind: "repository", Tracked: trackedIndex([]string{"tools/server.js"}), Files: []FileInput{{
			Path: ".mcp.json", Client: "claude-code", Format: "json", Scope: model.ScopeProject, Data: []byte(doc),
		}}}
		n := commandAt(t, produceCommands(t, u, &fileReader{}), cmdMCP, "node server.js")
		got := [2]string{cmdShow(field(t, n, "runs_tracked_script")), cmdShow(field(t, n, "script_path"))}
		if got != want {
			t.Errorf("cwd %s: tracked, script = %v, want %v", cwd, got, want)
		}
	}
}

// TestCommandFollowedKeepsDirectory: the lines of a followed script run in
// the directory of the command that runs it.
func TestCommandFollowedKeepsDirectory(t *testing.T) {
	t.Parallel()
	u := UnitInput{ID: acmeRepo, Kind: "repository", Tracked: trackedIndex([]string{"web/a.sh", "web/b.sh"}), Files: []FileInput{{
		Path: "web/package.json", Client: "generic", Format: "json", Scope: model.ScopeProject,
		Data: []byte(`{"scripts":{"setup":"bash a.sh"}}`),
	}}}
	p := produceCommands(t, u, &fileReader{files: map[string][]byte{"web/a.sh": []byte("bash b.sh\n")}})
	n := commandAt(t, p, cmdFollowed, "bash b.sh")
	if got := cmdShow(field(t, n, "script_path")); got != "web/b.sh" {
		t.Errorf("script_path = %s, want web/b.sh", got)
	}
}

// TestCommandGHABlockLines: the commands of a block scalar are on the lines
// of its text, also when it is anchored or reached through an alias.
func TestCommandGHABlockLines(t *testing.T) {
	t.Parallel()
	const wf = "on: push\n" +
		"jobs:\n" +
		"  a:\n" +
		"    steps:\n" +
		"      - run: &setup |\n" +
		"          echo one\n" +
		"          echo two\n" +
		"  b:\n" +
		"    steps:\n" +
		"      - run: *setup\n" +
		"      - run: '| echo'\n"
	u := UnitInput{ID: acmeRepo, Kind: "repository", Files: []FileInput{{
		Path: ".github/workflows/ci.yml", Client: "github-actions", Format: "yaml",
		Scope: model.ScopeProject, Data: []byte(wf),
	}}}
	var got []string
	for _, n := range produceCommands(t, u, &fileReader{}).Nodes {
		got = append(got, cmdShow(field(t, n, "job"))+" "+cmdShow(field(t, n, "line"))+" "+cmdShow(field(t, n, "command_line")))
	}
	want := []string{"a 6 echo one", "a 7 echo two", "b 6 echo one", "b 7 echo two", "b 11 | echo"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("commands (-want +got):\n%s", diff)
	}
}

// TestCommandTruncatedStrings: a hook or MCP command cut to the string limit
// yields a node with an Unknown command line, never a command of its prefix.
func TestCommandTruncatedStrings(t *testing.T) {
	t.Parallel()
	long := "bash s.sh " + strings.Repeat("a", MaxStringBytes)
	hook := singleHookUnit(long, trackedIndex([]string{"s.sh"}))
	mcp := hook
	mcp.Files = []FileInput{{
		Path: ".mcp.json", Client: "claude-code", Format: "json", Scope: model.ScopeProject,
		Data: []byte(`{"mcpServers":{"files":{"command":"` + long + `"}}}`),
	}}
	for kind, u := range map[string]UnitInput{cmdHook: hook, cmdMCP: mcp} {
		r := &fileReader{files: map[string][]byte{"s.sh": []byte("echo x\n")}}
		p := produceCommands(t, u, r)
		n := firstNode(t, p)
		if len(p.Nodes) != 1 || cmdShow(field(t, n, "source_kind")) != kind || len(r.asked) != 0 {
			t.Errorf("%s: %d nodes, read %v; want one %s node", kind, len(p.Nodes), r.asked, kind)
		}
		for _, k := range []string{"command_line", "program", "segments", "runs_tracked_script"} {
			if v := field(t, n, k); !v.IsUnknown() {
				t.Errorf("%s: %s is known, want Unknown", kind, k)
			}
		}
		if b, _ := field(t, n, "parse_fallback").Bool(); !b {
			t.Errorf("%s: parse_fallback is false", kind)
		}
	}
}

// TestCommandBudgetEnded: when the parse budget has ended, every file that
// holds commands and every script to follow is recorded unparsed with a
// parse_timeout diagnostic, and no script is read.
func TestCommandBudgetEnded(t *testing.T) {
	t.Parallel()
	u := singleHookUnit("bash s.sh", trackedIndex([]string{"s.sh"}))
	in := CommandInput{Nodes: ModelHooks(context.Background(), u).Nodes}
	r := &fileReader{files: map[string][]byte{"s.sh": []byte("echo x\n")}}
	in.ReadFile = r.read
	u.Files = append(
		u.Files,
		FileInput{Path: ".codex/config.toml", Client: "codex", Format: "toml", Scope: model.ScopeProject, Settings: true, Data: []byte("notify = [\"a\"]\n")},
		FileInput{Path: "Makefile", Client: "generic", Format: "line", Scope: model.ScopeProject, Data: []byte("a:\n\techo a\n")},
	)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := ModelCommands(ctx, u, in)
	want := []string{"s.sh", ".claude/settings.json", ".codex/config.toml", "Makefile"}
	var diags, unparsed []string
	for _, d := range p.Diagnostics {
		if d.Code == CodeParseTimeout {
			diags = append(diags, d.Path)
		}
	}
	for _, x := range p.Unparsed {
		unparsed = append(unparsed, x.Path)
	}
	if diff := cmp.Diff(want, diags); diff != "" {
		t.Errorf("parse_timeout diagnostics (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(want, unparsed); diff != "" {
		t.Errorf("unparsed (-want +got):\n%s", diff)
	}
	if len(r.asked) != 0 {
		t.Errorf("read %v after the budget ended", r.asked)
	}
}

// TestCommandAliasForms: every alias definition of a profile statement gives
// its own alias node, wherever the definition stands in the statement, also
// when the profile does not parse and its lines are used. A statement that
// runs something besides alias definitions keeps its profile_line node.
func TestCommandAliasForms(t *testing.T) {
	t.Parallel()
	const (
		yolo   = "claude --yolo"
		broken = "if [ -n \"$ZSH_VERSION\"; then\n" // no closing bracket or fi: the lines are used
	)
	for _, c := range []struct {
		name, path, data string
		want             []string // "<source_kind> <line> <command_line>" of the nodes that name an alias or yolo
	}{
		{"two statements on one line", "~/.zshrc", "alias a='ls'; alias b='" + yolo + "'\n", []string{"alias 1 ls", "alias 1 " + yolo}},
		{"list of definitions", "~/.zshrc", "alias a='ls' && alias b='" + yolo + "'\n", []string{"alias 1 ls", "alias 1 " + yolo}},
		{
			"guarded definition", "~/.bashrc", "command -v claude >/dev/null && alias cc='" + yolo + "'\n",
			[]string{"profile_line 1 command -v claude >/dev/null && alias cc='" + yolo + "'", "alias 1 " + yolo},
		},
		{"definition in an if block", "~/.bashrc", "if true; then\n  alias cc='" + yolo + "'\nfi\n", []string{"alias 2 " + yolo}},
		{"fallback line with two statements", "~/.zshrc", broken + "alias a='ls'; alias b='" + yolo + "'\n", []string{"alias 2 ls", "alias 2 " + yolo}},
		{"shell function", "~/.zshrc", "cc() {\n  " + yolo + " \"$@\"\n}\n", []string{"profile_line 2 " + yolo + " \"$@\""}},
		{"fish name and body", "~/.config/fish/config.fish", "alias cc '" + yolo + "'\n", []string{"alias 1 " + yolo}},
		{"fish body with an assignment", "~/.config/fish/config.fish", "alias --save cc 'A=1 " + yolo + "'\n", []string{"alias 1 A=1 " + yolo}},
		{"fish name=body", "~/.config/fish/config.fish", "alias cc='" + yolo + "'\n", []string{"alias 1 " + yolo}},
		{"listing an alias", "~/.zshrc", "alias cc\n", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			p := produceCommands(t, UnitInput{ID: "user", Kind: "user", Files: []FileInput{{
				Path: c.path, Client: "generic", Format: "line", Scope: model.ScopeUser, Data: []byte(c.data),
			}}}, &fileReader{})
			var got []string
			for _, n := range p.Nodes {
				kind, line, text := cmdShow(field(t, n, "source_kind")), cmdShow(field(t, n, "line")), cmdShow(field(t, n, "command_line"))
				if kind == cmdAlias || strings.Contains(text, yolo) {
					got = append(got, kind+" "+line+" "+text)
				}
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("commands = %q, want %q", got, c.want)
			}
		})
	}
}

// TestCommandWrappedScript: the wrappers that pkg/classify removes (env, sudo,
// nohup and the like) are skipped before the program token, so the script they
// start is found and followed. A wrapper whose options are not understood, or
// one that changes the directory of a relative path, makes
// runs_tracked_script Unknown, never false.
func TestCommandWrappedScript(t *testing.T) {
	t.Parallel()
	const script = "ci/check.sh"
	for _, tc := range []struct{ cmd, want string }{
		{"env bash " + script, "true"},
		{"/usr/bin/env -- bash " + script, "true"},
		{"env -i FOO=1 bash -e " + script, "true"},
		{"env -S 'bash -e' " + script, "true"},
		{"sudo -u ci bash " + script, "true"},
		{"sudo ./" + script, "true"},
		{"nohup ./" + script + " --fast", "true"},
		{"timeout 30 nice -n 5 sh " + script, "true"},
		{"exec " + script, "true"},
		{"sudo env FOO=1 bash $CLAUDE_PROJECT_DIR/" + script, "true"},
		{"env -C ci bash " + script, "?"},
		{"env --chdir=ci bash " + script, "?"},
		{"env -iC ci bash " + script, "?"},
		{"env -S '-C ci bash' " + script, "?"},
		{"sudo -D ci bash " + script, "?"},
		{"sudo -i bash " + script, "?"},
		{"env -C ci bash $CLAUDE_PROJECT_DIR/" + script, "true"},
		{"env -C ci npm test", "false"},
		{"sudo --no-such-option bash " + script, "?"},
		{"env", "false"},
		{"sudo npm ci", "false"},
		{"command -v " + script, "false"},
		{"env bash -c " + script, "false"},
		{"./env bash " + script, "false"},
		{"env bash " + script + "; bash -c 'if ('", "?"},
		{"bash " + script + "; bash -c 'if ('", "true"},
	} {
		t.Run(tc.cmd, func(t *testing.T) {
			t.Parallel()
			r := &fileReader{files: map[string][]byte{script: []byte("echo checked\n")}}
			p := produceCommands(t, singleHookUnit(tc.cmd, trackedIndex([]string{script})), r)
			if got := cmdShow(field(t, firstNode(t, p), "runs_tracked_script")); got != tc.want {
				t.Errorf("runs_tracked_script = %s, want %s", got, tc.want)
			}
			if got := len(followedOf(t, p)); (got == 1) != (tc.want == "true") {
				t.Errorf("followed nodes = %d, want them only for a tracked script", got)
			}
		})
	}
}

// TestCommandGHAShell: a run: step whose shell, its own or a default, is not
// a shell the parser reads is not taken for shell text: each line keeps its
// command_line and is marked parse_fallback, and its program, class and
// "runs no script" are not read from it as if it were.
func TestCommandGHAShell(t *testing.T) {
	t.Parallel()
	const wf = "on: push\n" +
		"defaults: {run: {shell: pwsh}}\n" +
		"jobs:\n" +
		"  a:\n" +
		"    defaults: {run: {shell: 'bash -e {0}'}}\n" +
		"    steps:\n" +
		"      - run: echo job-default\n" +
		"      - run: |\n" +
		"          import os\n" +
		"          ls = 1\n" +
		"        shell: python\n" +
		"      - run: echo matrix\n" +
		"        shell: ${{ matrix.shell }}\n" +
		"      - run: echo list\n" +
		"        shell: [bash]\n" +
		"      - run: echo sh\n" +
		"        shell: sh\n" +
		"  b:\n" +
		"    steps:\n" +
		"      - run: Get-ChildItem\n" +
		"      - run: bash ci/check.sh\n" +
		"      - run: echo env\n" +
		"        shell: /usr/bin/env bash {0}\n"
	u := UnitInput{
		ID: acmeRepo, Kind: "repository", Tracked: trackedIndex([]string{"ci/check.sh"}),
		Files: []FileInput{{
			Path: ".github/workflows/ci.yml", Client: "github-actions", Format: "yaml",
			Scope: model.ScopeProject, Data: []byte(wf),
		}},
	}
	p := produceCommands(t, u, &fileReader{files: map[string][]byte{"ci/check.sh": []byte("echo followed\n")}})
	for _, tc := range []struct {
		text string
		want []string // line, program, parse_fallback, runs_tracked_script
	}{
		{"echo job-default", []string{"7", "echo", "false", "false"}},
		{"import os", []string{"9", "?", "true", "?"}},
		{"ls = 1", []string{"10", "?", "true", "?"}},
		{"echo matrix", []string{"12", "?", "true", "?"}},
		{"echo list", []string{"14", "?", "true", "?"}},
		{"echo sh", []string{"16", "echo", "false", "false"}},
		{"Get-ChildItem", []string{"20", "?", "true", "?"}},
		{"bash ci/check.sh", []string{"21", "?", "true", "true"}},
		{"echo env", []string{"22", "echo", "false", "false"}},
	} {
		n := commandAt(t, p, cmdGHA, tc.text)
		var got []string
		for _, k := range []string{"line", "program", "parse_fallback", "runs_tracked_script"} {
			got = append(got, cmdShow(field(t, n, k)))
		}
		if diff := cmp.Diff(tc.want, got); diff != "" {
			t.Errorf("%q (-want +got):\n%s", tc.text, diff)
		}
		if tc.want[1] != "?" {
			continue
		}
		for _, k := range []string{"subcommand", "tokens", "segments"} {
			if v := field(t, n, k); !v.IsUnknown() {
				t.Errorf("%q: %s = %v, want Unknown", tc.text, k, v)
			}
		}
		if got := cmdShow(field(t, n, "class")); got != string(classify.ClassUnknown) {
			t.Errorf("%q: class = %s, want unknown", tc.text, got)
		}
	}
	if got := len(followedOf(t, p)); got != 1 {
		t.Errorf("followed nodes = %d, want 1", got)
	}
}

// TestCommandSecretHookIsUnknown: a hook command that holds a secret reaches
// the producer only in its redacted form, so what it runs is Unknown and it is
// marked parse_fallback; it never reads as a command that runs no script.
func TestCommandSecretHookIsUnknown(t *testing.T) {
	t.Parallel()
	u := singleHookUnit("TOKEN="+syntheticSecret+" bash s.sh", trackedIndex([]string{"s.sh"}))
	n := firstNode(t, produceCommands(t, u, &fileReader{}))
	for _, k := range []string{"program", "tokens", "segments", "runs_tracked_script"} {
		if v := field(t, n, k); !v.IsUnknown() {
			t.Errorf("%s = %v, want Unknown", k, v)
		}
	}
	if b, _ := field(t, n, "parse_fallback").Bool(); !b {
		t.Error("parse_fallback is false for a redacted command")
	}
}

// followHook runs the hook command over the tracked script with the content.
func followHook(t *testing.T, command, script, content string) Produced {
	t.Helper()
	u := singleHookUnit(command, trackedIndex([]string{script}))
	return produceCommands(t, u, &fileReader{files: map[string][]byte{script: []byte(content)}})
}

// commandLines are the "<line> <command_line> fallback=<parse_fallback>" of
// nodes.
func commandLines(t *testing.T, nodes []model.Node) []string {
	t.Helper()
	var out []string
	for _, n := range nodes {
		out = append(out, cmdShow(field(t, n, "line"))+" "+cmdShow(field(t, n, "command_line"))+
			" fallback="+cmdShow(field(t, n, "parse_fallback")))
	}
	return out
}

// TestCommandProjectRootExpansions: a script below a documented expansion of
// the project root is resolved from the root; another variable, also one whose
// name only starts like a root, stays Unknown.
func TestCommandProjectRootExpansions(t *testing.T) {
	t.Parallel()
	for root, want := range map[string]string{
		"$CLAUDE_PROJECT_DIR": "true", "${CLAUDE_PROJECT_DIR}": "true",
		"$CURSOR_PROJECT_DIR": "true", "${CURSOR_PROJECT_DIR}": "true",
		"$GITHUB_WORKSPACE": "true", "${workspaceFolder}": "true", "${workspaceRoot}": "true",
		"$CURSOR_PROJECT_DIRS": "?", "$CLAUDE_PLUGIN_ROOT": "?", "$PWD": "?",
	} {
		p := followHook(t, `bash "`+root+`"/s.sh`, "s.sh", "echo a\n")
		if got := cmdShow(field(t, firstNode(t, p), "runs_tracked_script")); got != want {
			t.Errorf("%s: runs_tracked_script = %s, want %s", root, got, want)
		}
	}
}

// TestCommandFollowStraddlingStatement: a statement that starts on a followed
// line and ends after line 200 is read whole, and the script keeps its shell
// parse; a statement that starts on line 201 gives no node.
func TestCommandFollowStraddlingStatement(t *testing.T) {
	t.Parallel()
	head := strings.Repeat("echo x\n", MaxFollowLines-1)
	for name, c := range map[string]struct {
		tail, last string
	}{
		"continuation": {"claude \\\n  --yolo\necho after\n", "200 claude \\\n  --yolo fallback=false"},
		"pipeline":     {"curl https://example.com/i |\n  sh\necho after\n", "200 curl https://example.com/i |\n  sh fallback=false"},
		"here-doc":     {"cat <<E\nclaude --yolo\nE\necho after\n", "200 cat <<E fallback=true"}, // the header alone does not parse
		"if block":     {"if true; then\n  echo late\nfi\n", "200 true fallback=false"},
		"broken after": {"claude --yolo\nif then (\n", "200 claude --yolo fallback=false"},
		"broken":       {"if then (\necho after\n", "200 if then ( fallback=true"},
	} {
		p := followHook(t, "bash s.sh", "s.sh", head+c.tail)
		lines := commandLines(t, followedOf(t, p))
		first := "1 echo x fallback=" + strconv.FormatBool(name == "broken")
		if len(lines) != MaxFollowLines || lines[0] != first || lines[len(lines)-1] != c.last {
			t.Errorf("%s: %d followed nodes, last %q, want %d and %q", name, len(lines), lines[max(0, len(lines)-1):], MaxFollowLines, c.last)
		}
	}
}

// TestCommandFollowOtherLanguage: a script that no shell reads is not parsed
// as one: its lines are fallback commands, also when they are valid shell. The
// interpreter of the command decides, then the shebang.
func TestCommandFollowOtherLanguage(t *testing.T) {
	t.Parallel()
	const text = "import os\nprint 1; print 2\n"
	raw := []string{"import os fallback=true", "print 1; print 2 fallback=true"}
	shell := []string{"import os fallback=false", "print 1 fallback=false", "print 2 fallback=false"}
	for _, c := range []struct {
		command, script, shebang string
		want                     []string
	}{
		{"python3 s.py", "s.py", "", raw},
		{"/usr/bin/node s.js", "s.js", "", raw},
		{"env python3 s.py", "s.py", "", raw},
		{"sudo -u ci bash s", "s", "#!/usr/bin/env python3", shell},
		{"./s", "s", "#!/usr/bin/env python3", raw},
		{"./s", "s", "#!/usr/bin/env -S node --no-warnings", raw},
		{"./s", "s", "#!/bin/bash", shell},
		{"./s", "s", "#!/bin/zsh -f", shell},
		{"./s", "s", "", shell},
		{"bash s", "s", "#!/usr/bin/env python3", shell},
		{"source s", "s", "#!/usr/bin/env python3", shell},
	} {
		p := followHook(t, c.command, c.script, c.shebang+"\n"+text)
		var got []string
		for _, l := range commandLines(t, followedOf(t, p)) {
			if _, rest, _ := strings.Cut(l, " "); !strings.HasPrefix(rest, "#!") {
				got = append(got, rest)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s with %q: followed %q, want %q", c.command, c.shebang, got, c.want)
		}
	}
}

// TestCommandPowerShell: a repository *.ps1 gives script_line nodes, a
// PowerShell profile profile_line nodes and an alias node for the body of a
// one-line function, all marked parse_fallback; comments give none, and a
// block comment that is never closed hides nothing.
func TestCommandPowerShell(t *testing.T) {
	t.Parallel()
	const text = "<# setup\nclaude --yolo\n#> npm ci\n# claude --yolo\nclaude `\n  --yolo\nfunction cc { claude --yolo @args }\n"
	const profile = "~/.config/powershell/profile.ps1"
	for _, c := range []struct {
		name, path string
		scope      model.Scope
		text       string
		want       []string
	}{
		{"script", "tools/Setup.PS1", model.ScopeProject, text, []string{
			"script_line 3 npm ci", "script_line 5 claude    --yolo", "script_line 7 function cc { claude --yolo @args }",
		}},
		{"profile", profile, model.ScopeUser, text, []string{
			"profile_line 3 npm ci", "profile_line 5 claude    --yolo", "alias 7 claude --yolo @args",
		}},
		{"open comment", profile, model.ScopeUser, "<# setup\nclaude --yolo\n", []string{
			"profile_line 1 <# setup", "profile_line 2 claude --yolo",
		}},
	} {
		kind := "repository"
		if c.scope == model.ScopeUser {
			kind = "user"
		}
		p := produceCommands(t, UnitInput{ID: "u", Kind: kind, Files: []FileInput{{
			Path: c.path, Client: "generic", Format: "line", Scope: c.scope, Data: []byte(c.text),
		}}}, &fileReader{})
		var got []string
		for _, n := range p.Nodes {
			got = append(got, cmdShow(field(t, n, "source_kind"))+" "+cmdShow(field(t, n, "line"))+" "+cmdShow(field(t, n, "command_line")))
			if b, _ := field(t, n, "parse_fallback").Bool(); !b {
				t.Errorf("%s: parse_fallback is false for %q", c.name, got[len(got)-1])
			}
		}
		if diff := cmp.Diff(c.want, got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", c.name, diff)
		}
	}
	t.Run("followed", func(t *testing.T) {
		t.Parallel()
		got := commandLines(t, followedOf(t, followHook(t, "./s.ps1", "s.ps1", text+strings.Repeat("npm ci\n", MaxFollowLines))))
		if len(got) != MaxFollowLines-4 || got[0] != "3 npm ci fallback=true" || got[1] != "5 claude    --yolo fallback=true" {
			t.Errorf("%d followed nodes %q", len(got), got[:min(2, len(got))])
		}
	})
	t.Run("budget ended", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		p := ModelCommands(ctx, UnitInput{ID: "u", Kind: "repository", Files: []FileInput{{
			Path: "a.ps1", Client: "generic", Format: "line", Scope: model.ScopeProject, Data: []byte(text),
		}}}, CommandInput{})
		if len(p.Nodes) != 0 || len(p.Unparsed) != 1 || len(p.Diagnostics) != 1 {
			t.Errorf("%d nodes, unparsed %v, diagnostics %v; want the file unparsed", len(p.Nodes), p.Unparsed, p.Diagnostics)
		}
	})
}

// TestCommandDiagnosticsOnce: the YAML diagnostics of a workflow come from the
// workflow producer alone, and a script that is both a file of the unit and
// followed reports its diagnostics once.
func TestCommandDiagnosticsOnce(t *testing.T) {
	t.Parallel()
	wf := FileInput{
		Path: ".github/workflows/ci.yml", Client: "github-actions", Format: "yaml", Scope: model.ScopeProject,
		Data: []byte("on: push\njobs:\n  a:\n    steps:\n      - run: echo a\n---\nb: 1\n"),
	}
	u := UnitInput{ID: acmeRepo, Kind: "repository", Files: []FileInput{wf}}
	steps := ModelWorkflowSteps(context.Background(), u, wf, StepInput{})
	if len(steps.Diagnostics) == 0 {
		t.Fatal("the workflow producer reports no diagnostic")
	}
	if p := ModelCommands(context.Background(), u, CommandInput{Nodes: steps.Nodes}); len(p.Nodes) != 1 || len(p.Diagnostics) != 0 {
		t.Errorf("%d nodes, want 1; command producer repeats %v", len(p.Nodes), p.Diagnostics)
	}

	const script = "s.sh"
	u = singleHookUnit("bash "+script, trackedIndex([]string{script}))
	data := []byte("if then (\n")
	u.Files = append(u.Files, FileInput{Path: script, Client: "generic", Format: "line", Scope: model.ScopeProject, Data: data})
	p := produceCommands(t, u, &fileReader{files: map[string][]byte{script: data}})
	if len(p.Diagnostics) != 1 || p.Diagnostics[0].Code != CodeShellParseFallback {
		t.Errorf("diagnostics = %v, want one shell_parse_fallback", p.Diagnostics)
	}
}

// TestCommandFollowNodeCap: one line can hold many commands, so the followed
// nodes of a unit are capped at MaxFollowNodes; the script that crosses the cap
// is recorded unparsed for command.
func TestCommandFollowNodeCap(t *testing.T) {
	t.Parallel()
	const script = "s.sh"
	for _, over := range []int{0, 1} {
		p := followHook(t, "bash "+script, script, strings.Repeat("a;", MaxFollowNodes+over)+"\n")
		if got := len(followedOf(t, p)); got != MaxFollowNodes {
			t.Errorf("%d commands: %d followed nodes, want %d", MaxFollowNodes+over, got, MaxFollowNodes)
		}
		if len(p.Unparsed) != over {
			t.Errorf("%d commands: unparsed %v", MaxFollowNodes+over, p.Unparsed)
		}
	}
}
