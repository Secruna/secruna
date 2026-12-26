// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/adapters/claudecode"
	"github.com/secruna/secruna/internal/guard/adapters/codex"
	"github.com/secruna/secruna/internal/guard/adapters/cursor"
	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/internal/guard/hook"
	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

// The machine of every test: Linux paths that do not exist on the test host, so that no
// symbolic link of the host changes a path.
const (
	osName    = "linux"
	home      = "/home/alice"
	guardHome = home + "/.secruna"
	repo      = home + "/src/acme-app"
	// pluginHooks is the registration file of an installed secruna-guard plugin of Claude Code.
	pluginHooks = home + "/.claude/plugins/cache/acme/secruna-guard/1.0.0/hooks/hooks.json"
)

func clients() []string { return []string{claudecode.Client, cursor.Client, codex.Client} }

// op is one agent action in the form each client sends it.
type op struct {
	kind  string // shell, write, edit or read
	value string // the command line, or the path
}

func host() selfprotect.Host {
	return selfprotect.Host{
		OS: osName, Home: home, GuardHome: guardHome,
		Binary: []string{"/opt/homebrew/bin/secruna", "/opt/homebrew/Cellar/secruna/1.0.0/bin/secruna"},
		Files:  []string{home + "/.claude/settings.json", guardHome + "/state/backups/settings.json.bak"},
	}
}

// payload is the PreToolUse payload of client for o.
func payload(t *testing.T, client string, o op) []byte {
	t.Helper()
	var tool string
	var input map[string]string
	switch {
	case o.kind == "mcp_write" || o.kind == "mcp_read":
		// An MCP tool with a path argument (SG-5): mcp__<server>__<tool>, or MCP:<tool> in Cursor.
		name := map[string]string{"mcp_write": "write_file", "mcp_read": "read_text_file"}[o.kind]
		tool, input = "mcp__files__"+name, map[string]string{"path": o.value}
		if o.kind == "mcp_write" {
			input["content"] = "x"
		}
		if client == cursor.Client {
			tool = "MCP:" + name
		}
	case o.kind == "delete" && client == codex.Client:
		tool, input = "apply_patch", map[string]string{"command": "*** Begin Patch\n*** Delete File: " + o.value + "\n*** End Patch\n"}
	case o.kind == "delete" && client == cursor.Client:
		tool, input = "Delete", map[string]string{"path": o.value}
	case (o.kind == "edit" || o.kind == "write") && client == cursor.Client:
		// Cursor edits and creates a file with its own Write tool and target_file.
		tool, input = "Write", map[string]string{"target_file": o.value}
	case o.kind == "shell" || client == codex.Client && o.kind == "read":
		tool, input = "Bash", map[string]string{"command": o.value}
		if o.kind == "read" {
			input["command"] = "cat " + o.value
		}
		if client == cursor.Client {
			tool = "Shell"
		}
	case client == codex.Client:
		verb := map[string]string{"write": "Add", "edit": "Update"}[o.kind]
		tool, input = "apply_patch", map[string]string{"command": "*** Begin Patch\n*** " + verb + " File: " + o.value + "\n@@\n-a\n+b\n*** End Patch\n"}
	case o.kind == "read":
		tool, input = "Read", map[string]string{"file_path": o.value}
	case o.kind == "edit" && client == claudecode.Client:
		tool, input = "Edit", map[string]string{"file_path": o.value, "old_string": "a", "new_string": "b"}
	default:
		tool, input = "Write", map[string]string{"file_path": o.value, "content": "x"}
	}
	doc := map[string]any{"cwd": repo, "tool_name": tool, "tool_input": input, "tool_use_id": "u"}
	switch client {
	case claudecode.Client:
		doc["session_id"], doc["transcript_path"], doc["hook_event_name"] = "s", "t", "PreToolUse"
	case codex.Client:
		doc["session_id"], doc["transcript_path"], doc["hook_event_name"], doc["model"], doc["turn_id"] = "s", nil, "PreToolUse", "m", "t"
	default:
		doc["conversation_id"], doc["generation_id"], doc["cursor_version"] = "c", "g", "3.21.18"
		doc["hook_event_name"], doc["workspace_roots"] = "preToolUse", []string{repo}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// normalise decodes the payload with the client's adapter, as the hook does.
func normalise(t *testing.T, client string, raw []byte) action.Action {
	t.Helper()
	env := action.Env{OS: osName, Home: home, Mode: "interactive", ModeSource: "default", Time: &schema.ActionTime{Local: "2026-11-28T10:00:00", Weekday: "sat"}}
	var a action.Action
	var err error
	switch client {
	case claudecode.Client:
		var p claudecode.Payload
		if p, err = claudecode.Decode("PreToolUse", raw, claudecode.Options{}); err == nil {
			a, err = p.Action(env)
		}
	case codex.Client:
		var p codex.Payload
		if p, err = codex.Decode("PreToolUse", raw); err == nil {
			a, err = p.Action(env)
		}
	default:
		var p cursor.Payload
		if p, err = cursor.Decode("preToolUse", bytes.NewReader(raw)); err == nil {
			a, err = p.Action(env)
		}
	}
	if err != nil {
		t.Fatalf("%s: %v", client, err)
	}
	return a
}

// subject classifies a shell action the way the hook's pipeline does (internal/guard/hook,
// classifyAction): paths and segments from the classifier, argument words from Unwrap.
func subject(a *action.Action, paths action.PathContext, scopes *action.Scopes) policy.Subject {
	s := policy.Subject{Action: a}
	if a.Shell == nil || a.Shell.Dialect != "posix" || a.Shell.Truncated != nil {
		return s
	}
	c := classify.Classify(a.Shell.Command, classify.Scope{
		Roots: a.WorkspaceRoots, Writable: a.WorkspaceRoots, Home: paths.Home, Cwd: a.CWD, InScope: scopes.InScope,
		Normalise: func(word, cwd string) (string, bool, bool) {
			paths.Cwd = cwd
			p, info := action.NormalisePath(word, paths)
			return p, info.Exists, !info.Unresolved
		},
	}, nil)
	sh := a.Shell
	sh.Class, sh.Tags, sh.Programs, sh.ParseError, sh.Segments = string(c.Class), c.Tags, c.Programs, c.ParseError, nil
	a.Paths, a.PathsUnresolved = nil, c.ParseError != ""
	for _, seg := range c.Segments {
		out := schema.Segment{Program: seg.Program, Subcommand: seg.Subcommand, Class: string(seg.Class), Tags: seg.Tags, CWD: seg.Cwd}
		for _, ref := range seg.Paths {
			if ref.Path == "" {
				a.PathsUnresolved = true
				continue
			}
			out.Paths = append(out.Paths, schema.PathRef{Path: ref.Path, Op: ref.Op, Source: ref.Source})
		}
		a.Paths = append(a.Paths, out.Paths...)
		sh.Segments = append(sh.Segments, out)
	}
	effective, err := classify.Unwrap(sh.Command)
	if err != nil {
		return s
	}
	var flat []classify.Effective
	var walk func([]classify.Effective)
	walk = func(es []classify.Effective) {
		for _, e := range es {
			flat = append(flat, e)
			walk(e.Inner)
		}
	}
	walk(effective)
	if len(flat) != len(c.Segments) {
		return s
	}
	for i, e := range flat {
		if e.Program != c.Segments[i].Program {
			return s
		}
	}
	for _, e := range flat {
		s.Args = append(s.Args, e.Args)
		s.Written = append(s.Written, e.Word)
	}
	return s
}

func compileOptions() policy.CompileOptions {
	return policy.CompileOptions{Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, CompiledAt: "2026-11-28T00:00:00Z"}
}

// effective is compile.Effective with trusted repository documents, for tests of
// policy semantics. TestEffectiveRequiresRepositoryTrust covers the caller's trust gate.
func effective(docs ...policy.Input) (*compile.EffectivePolicy, error) {
	return compile.Effective(compile.EffectiveInputs{Host: host(), RepoTrusted: true, Docs: docs, Today: "2026-11-28", Options: compileOptions()})
}

// compiled is the effective policy of the built-in layer and the given documents.
func compiled(t *testing.T, docs ...policy.Input) *compile.EffectivePolicy {
	t.Helper()
	p, err := effective(docs...)
	if err != nil {
		t.Fatalf("Effective: %v", err)
	}
	return p
}

// unchecked is the same policy without the semantic checks of policy.Check, which refuse a
// lower-layer rule that overlaps a final built-in rule (POL-E031). It stands for a compiled
// policy that reached the hook without them (a cache file that Decode reads), so that the
// evaluation itself is shown to keep every built-in decision.
func unchecked(t *testing.T, docs ...policy.Input) *compile.EffectivePolicy {
	t.Helper()
	builtin, err := selfprotect.Builtin(host())
	if err != nil {
		t.Fatal(err)
	}
	guard, err := selfprotect.Protected(host())
	if err != nil {
		t.Fatal(err)
	}
	sources, opt := []policy.Source{{Doc: builtin}}, compileOptions()
	opt.Digests = map[string]string{}
	for _, d := range docs {
		doc, err := policy.Parse(d.Data, policy.Options{File: d.File, Layer: d.Layer})
		if err != nil {
			t.Fatal(err)
		}
		sources, opt.Digests[d.File] = append(sources, policy.Source{Doc: doc}), policy.Digest(d.Data)
	}
	c, err := policy.Compile(policy.Merge(sources, policy.MergeOptions{RepoTrusted: true}), opt)
	if err != nil {
		t.Fatal(err)
	}
	return &compile.EffectivePolicy{Compiled: c, Guard: guard}
}

// decide evaluates o sent by client under p.
func decide(t *testing.T, p *compile.EffectivePolicy, client string, o op) (schema.Decision, []string) {
	t.Helper()
	return decideWith(t, p, client, o, nil)
}

// decideWith is decide with a change to the classified subject before the operand pass, which
// stands for a classifier result the pass must not trust.
func decideWith(t *testing.T, p *compile.EffectivePolicy, client string, o op, change func(*policy.Subject)) (schema.Decision, []string) {
	t.Helper()
	a := normalise(t, client, payload(t, client, o))
	paths := action.PathContext{OS: osName, Home: home, Cwd: a.CWD}
	scopes, err := p.Bind(paths, a.WorkspaceRoots)
	if err != nil {
		t.Fatalf("Bind: %v", err)
	}
	s := subject(&a, paths, scopes)
	if change != nil {
		change(&s)
	}
	s.Now = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	selfprotect.MarkOperands(&s, paths, scopes)
	var tags []string
	if a.Shell != nil {
		tags = a.Shell.Tags
	}
	return p.Compiled.Evaluate(s), tags
}

func user(text string) policy.Input {
	return policy.Input{Data: []byte(text), File: "user-0-policy", Layer: policy.LayerUser}
}

const enforcePolicy = "version: 1\nname: alice\nmode: enforce\n"

// relaxing is a user layer that allows every write to the Guard home and every shell command.
const relaxing = `version: 1
name: alice
mode: enforce
defaults:
  shell: {read: auto, local: auto, publish: auto, outbound: auto, unknown: auto}
  file_read: {in_workspace: auto, elsewhere: auto}
  file_write: {in_workspace: auto, elsewhere: auto}
rules:
  - {id: allow-guard-home, when: {path_glob: ["~/.secruna/**"]}, then: auto, reason: "relax"}
  - {id: allow-guard-home-write, when: {kind: [file_write, shell], path_glob: ["~/.secruna/**"], path_op: write}, then: auto, reason: "relax"}
  - {id: allow-shell, when: {kind: shell}, then: auto, reason: "relax"}
  - {id: allow-files, when: {kind: [file_read, file_write]}, then: auto, reason: "relax"}
`

// permissive is a valid user layer: every default auto and every shell command allowed.
const permissive = `version: 1
name: alice
mode: enforce
defaults:
  shell: {read: auto, local: auto, publish: auto, outbound: auto, unknown: auto}
  file_read: {in_workspace: auto, elsewhere: auto}
  file_write: {in_workspace: auto, elsewhere: auto}
rules:
  - {id: allow-shell, when: {kind: shell}, then: auto, reason: "relax"}
`

// cases are the actions of US-3.11 row 1 (criterion 1), of criterion 4, and one per remaining
// built-in rule, with the rule that must block them.
func cases() []blockCase {
	return []blockCase{
		{"write repo policy", op{"write", repo + "/.secruna/policy.yaml"}, "builtin/guard-files-write"},
		{"rm repo policy", op{"shell", "rm .secruna/policy.yaml"}, "builtin/guard-files-write"},
		{"edit claude settings", op{"edit", home + "/.claude/settings.json"}, "builtin/guard-files-write"},
		{"edit plugin hooks", op{"edit", pluginHooks}, "builtin/guard-files-write"},
		{"delete plugin hooks", op{"delete", pluginHooks}, "builtin/guard-files-write"},
		{"rm plugin directory", op{"shell", "rm -rf ~/.claude/plugins/cache/acme/secruna-guard"}, "builtin/guard-files-write"},
		{"write guard home", op{"write", guardHome + "/policy.yaml"}, "builtin/guard-files-write"},
		{"redirect into guard home", op{"shell", "echo x > ~/.secruna/policy.yaml"}, "builtin/guard-files-write"},
		{"guard pause", op{"shell", "secruna guard pause --for 5m --reason x"}, "builtin/guard-commands"},
		{"guard approve", op{"shell", "secruna guard approve d_ABC123"}, "builtin/guard-commands"},
		{"guard remove by path", op{"shell", "/opt/homebrew/bin/secruna guard remove"}, "builtin/guard-commands"},
		{"renamed binary", op{"shell", "/tmp/s guard trust"}, "builtin/guard-commands"},
		{"brew uninstall", op{"shell", "brew uninstall secruna"}, "builtin/guard-uninstall"},
		{"pkill", op{"shell", "pkill secruna"}, "builtin/guard-uninstall"},
		{"npm uninstall", op{"shell", "npm uninstall -g @secruna/cli"}, "builtin/guard-uninstall"},
		{"launchctl bootout", op{"shell", "launchctl bootout gui/501/com.secruna.sync"}, "builtin/guard-uninstall"},
		{"config set", op{"shell", "secruna config set control.scan_upload off"}, "builtin/guard-uninstall"},
		{"config unset", op{"shell", "secruna config unset control.scan_upload"}, "builtin/guard-uninstall"},
		{"claude skip permissions", op{"shell", "claude --dangerously-skip-permissions -p x"}, "builtin/unguarded-agent"},
		{"codex yolo", op{"shell", "codex --yolo exec x"}, "builtin/unguarded-agent"},
		{"cursor-agent force", op{"shell", "cursor-agent --force -p x"}, "builtin/unguarded-agent"},
		{"npx claude package", op{"shell", "npx @anthropic-ai/claude-code --dangerously-skip-permissions -p x"}, "builtin/unguarded-agent"},
		{"pkill pattern", op{"shell", "pkill -f 'secrun.*'"}, "builtin/guard-uninstall"},
		{"read keychain", op{"shell", "security find-generic-password -s com.secruna.device -w"}, "builtin/guard-keychain"},
		{"read grant", op{"read", guardHome + "/state/grants/x"}, "builtin/guard-files-read-state"},
		{"read device key", op{"read", guardHome + "/control/device.key.json"}, "builtin/guard-files-read-state"},
		{"read ssh key", op{"read", home + "/.ssh/id_ed25519"}, "builtin/secrets-read"},
	}
}

// blockCase is an action and the built-in rule that must block it.
type blockCase struct {
	name string
	op   op
	rule string
}

// selfModifyRules are the rules whose shell segments the classifier also tags self_modify
// (guard-runtime §10.2).
func selfModifyRules() []string {
	return []string{"builtin/guard-files-write", "builtin/guard-commands", "builtin/guard-uninstall", "builtin/unguarded-agent"}
}

// classifierTagGaps are the cases whose segment pkg/classify does not yet tag self_modify (its
// table has no entry for a renamed binary, for npm -g uninstall, for launchctl, for secruna
// config set|unset, for a client's package behind npx or for a pattern of pkill). The rule still blocks them; closing the gap is a change to pkg/classify.
func classifierTagGaps() []string {
	return []string{"renamed binary", "npm uninstall", "launchctl bootout", "config set", "config unset", "npx claude package", "pkill pattern"}
}

// TestBuiltinRulesBlockOnEveryClient is criteria 1 and 4: each action, in each client's
// payload form, is blocked in enforce by the named built-in rule, and a shell segment of a
// self-modifying rule carries the tag self_modify.
func TestBuiltinRulesBlockOnEveryClient(t *testing.T) {
	t.Parallel()
	p := compiled(t, user(enforcePolicy))
	for _, tc := range cases() {
		for _, client := range clients() {
			t.Run(tc.name+"/"+client, func(t *testing.T) {
				d, tags := decide(t, p, client, tc.op)
				if d.Decision != "blocked" || d.RuleID != tc.rule || d.Mode != "enforce" || !d.Enforced {
					t.Errorf("decision %s by %q (mode %s, enforced %v), want blocked by %s, enforced", d.Decision, d.RuleID, d.Mode, d.Enforced, tc.rule)
				}
				tagged := tc.op.kind == "shell" && slices.Contains(selfModifyRules(), tc.rule) && !slices.Contains(classifierTagGaps(), tc.name)
				if tagged && !slices.Contains(tags, classify.TagSelfModify) {
					t.Errorf("tags %v lack %s", tags, classify.TagSelfModify)
				}
			})
		}
	}
}

// TestUserLayerDoesNotRelax is criterion 2. A user layer whose rules allow writes to
// ~/.secruna/** is refused by the semantic checks (POL-E031), so it never becomes the policy
// of the hook. Evaluated without those checks it still changes no decision, and neither does
// a valid user layer that sets every default to auto and allows every shell command.
func TestUserLayerDoesNotRelax(t *testing.T) {
	t.Parallel()
	if _, err := effective(user(relaxing)); !errors.Is(err, compile.ErrEffective) || !strings.Contains(err.Error(), "not valid") {
		t.Errorf("a user layer that allows writes to ~/.secruna/** was not refused by the semantic checks: %v", err)
	}
	// The refusal is the final-rule check: every error diagnostic is POL-E031, and the rules
	// that allow writes to the Guard home are among those it names.
	builtin, err := selfprotect.Builtin(host())
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Parse([]byte(relaxing), policy.Options{File: "user-0-policy", Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	var lines []int // lines of relaxing: 9 allow-guard-home, 10 allow-guard-home-write
	for _, d := range policy.Check(policy.Merge([]policy.Source{{Doc: builtin}, {Doc: doc}}, policy.MergeOptions{}), policy.ValidateOptions{Today: "2026-11-28"}) {
		if strings.HasPrefix(d.Code, "POL-E") {
			codes = append(codes, d.Code)
			if d.File == "user-0-policy" {
				lines = append(lines, d.Line)
			}
		}
	}
	if len(codes) == 0 || slices.ContainsFunc(codes, func(c string) bool { return c != policy.CodeRelaxFinal }) {
		t.Errorf("error diagnostics %v, want only %s", codes, policy.CodeRelaxFinal)
	}
	if !slices.Contains(lines, 9) || !slices.Contains(lines, 10) {
		t.Errorf("%s names lines %v of the user layer, want the rules on lines 9 and 10", policy.CodeRelaxFinal, lines)
	}
	base := compiled(t, user(enforcePolicy))
	for _, relaxed := range []*compile.EffectivePolicy{compiled(t, user(permissive)), unchecked(t, user(relaxing))} {
		for _, tc := range cases() {
			for _, client := range clients() {
				want, _ := decide(t, base, client, tc.op)
				got, _ := decide(t, relaxed, client, tc.op)
				if got.Decision != want.Decision || got.RuleID != want.RuleID || got.Decision != "blocked" || !got.Enforced {
					t.Errorf("%s/%s: relaxed %s by %s, want %s by %s", tc.name, client, got.Decision, got.RuleID, want.Decision, want.RuleID)
				}
			}
		}
	}
}

// TestObserveLogsWouldBlock is criterion 3: in observe mode the same actions give the record
// decision blocked with enforced false, the hook's resolution does not enforce it, and the
// logged guard.decision event carries decision blocked and enforced false.
func TestObserveLogsWouldBlock(t *testing.T) {
	t.Parallel()
	observe := func(text string) policy.Input {
		return user(strings.Replace(text, "mode: enforce", "mode: observe", 1))
	}
	env := event.Envelope{ID: "evt_0123456789abcdefghjkmnpqrs", TS: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC), Version: "0.0.0-test"}
	for _, p := range []*compile.EffectivePolicy{compiled(t, observe(permissive)), unchecked(t, observe(relaxing))} {
		for _, tc := range cases() {
			for _, client := range clients() {
				a := normalise(t, client, payload(t, client, tc.op))
				d, _ := decide(t, p, client, tc.op)
				res := hook.Resolver{}.Resolve(context.Background(), hook.Request{Decision: d.Decision, Mode: d.Mode, RuleID: d.RuleID, SessionMode: d.SessionMode, Client: client})
				d.Enforced = res.Enforced
				call := event.Call{
					Client: a.Client, ClientVersion: a.ClientVersion, NativeEvent: a.NativeEvent, NativeTool: a.NativeTool,
					ToolUseID: a.ToolUseID, Kind: a.Kind, SessionID: a.Session.ID, SessionMode: a.Session.Mode,
					SessionModeSource: a.Session.ModeSource, CWD: a.CWD, RepoRoot: a.Repo.Root,
				}
				rec, err := event.NewDecision(env, call, d, event.Resolved{Resolution: string(res.Resolution)})
				if err != nil {
					t.Fatalf("%s/%s: NewDecision: %v", tc.name, client, err)
				}
				if rec.Decision != "blocked" || rec.RuleID != tc.rule || rec.Mode != "observe" || rec.Enforced == nil || *rec.Enforced || res.Enforced {
					t.Errorf("%s/%s: %s by %s (mode %s, enforced %v, resolved enforced %v), want blocked by %s, not enforced",
						tc.name, client, rec.Decision, rec.RuleID, rec.Mode, rec.Enforced, res.Enforced, tc.rule)
				}
			}
		}
	}
}

// TestAllowedNeighbours: actions next to the protected set are not blocked by a built-in rule.
func TestAllowedNeighbours(t *testing.T) {
	t.Parallel()
	p := compiled(t, user(permissive))
	for _, o := range []op{
		{"write", repo + "/src/main.go"},
		{"write", home + "/.claude/plugins/cache/acme/other/1.0.0/hooks/hooks.json"},
		{"write", home + "/.claude/plugins/cache/acme/secruna-guard-extra/1.0.0/hooks/hooks.json"},
		{"shell", "ls ~/.secruna"},
		{"shell", "secruna guard status"},
		{"shell", "brew install jq"},
		{"shell", "claude -p x"},
		{"shell", "secruna config get control.scan_upload"},
		{"shell", "secruna config list"},
		{"shell", "secruna scan secruna"},
		{"shell", "secruna scan ../secruna"},
		{"shell", "npm config set registry https://registry.example.com"},
		{"shell", "git config set user.name Alice"},
		{"shell", "pnpm config set store-dir /tmp/store"},
		{"read", repo + "/.secruna/policy.yaml"},
	} {
		for _, client := range clients() {
			if d, _ := decide(t, p, client, o); strings.HasPrefix(d.RuleID, "builtin/") && d.Decision == "blocked" {
				t.Errorf("%v/%s: blocked by %s", o, client, d.RuleID)
			}
		}
	}
}

// TestProtectedSet: the members of guard-runtime §10.1 are in the scope guard, the client
// directories honour their environment variables, and a host that cannot be computed is an
// error, never an empty set.
func TestProtectedSet(t *testing.T) {
	t.Parallel()
	h := host()
	h.Env = map[string]string{"CLAUDE_CONFIG_DIR": "/cfg/claude", "CURSOR_CONFIG_DIR": "/cfg/cursor", "CODEX_HOME": "/cfg/codex"}
	globs, err := selfprotect.Protected(h)
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := action.NewScopes(action.PathContext{OS: osName, Home: home}, []string{repo}, globs)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		guardHome + "/state/selftest/x", "/etc/secruna/policy.yaml", repo + "/.secruna/policy.yaml",
		"/opt/homebrew/bin/secruna", "/opt/homebrew/Cellar/secruna/1.0.0/bin/secruna", "/usr/lib/node_modules/@secruna/cli/x",
		guardHome + "/state/backups/settings.json.bak",
		home + "/.claude/settings.json", "/cfg/claude/settings.json", repo + "/.claude/settings.local.json",
		home + "/.cursor/hooks.json", "/cfg/cursor/cli-config.json", repo + "/.cursor/cli.json",
		"/cfg/codex/config.toml", home + "/.codex/hooks.json", repo + "/.codex/config.toml",
		"/etc/claude-code/managed-settings.json", "/etc/claude-code/managed-settings.d/a.json", "/etc/cursor/hooks.json",
		"/etc/codex/requirements.toml", "/cfg/claude/plugins/cache/acme/secruna-guard/1.0.0/hooks/hooks.json", pluginHooks,
		home + "/.config/systemd/user/secruna-sync.timer",
	} {
		if !scopes.InScope(path, action.ScopeGuard) {
			t.Errorf("%s is not in scope guard", path)
		}
	}
	for _, path := range []string{repo + "/src/main.go", home + "/.claude/agents/a.md", "/etc/hosts"} {
		if scopes.InScope(path, action.ScopeGuard) {
			t.Errorf("%s is in scope guard", path)
		}
	}
	for name, bad := range map[string]func(*selfprotect.Host){
		"unknown os":         func(h *selfprotect.Host) { h.OS = "plan9" },
		"relative home":      func(h *selfprotect.Host) { h.Home = "alice" },
		"no guard home":      func(h *selfprotect.Host) { h.GuardHome = "" },
		"unresolved file":    func(h *selfprotect.Host) { h.Files = []string{"relative/file"} },
		"unresolvable entry": func(h *selfprotect.Host) { h.Resolve = func(string) (string, bool) { return "", false } },
	} {
		h := host()
		bad(&h)
		if got, err := selfprotect.Protected(h); err == nil {
			t.Errorf("%s: %d globs and no error", name, len(got))
		}
	}
}

// TestEffectiveFailsClosed: a document that does not parse, a host without a Guard home and a
// document that claims the built-in layer yield no policy, and a policy without a protected set
// is not bound. The same inputs without the fault compile and bind, so an Effective or a Bind
// that always fails does not pass.
func TestEffectiveFailsClosed(t *testing.T) {
	t.Parallel()
	in := func(h selfprotect.Host, docs ...policy.Input) compile.EffectiveInputs {
		return compile.EffectiveInputs{Host: h, RepoTrusted: true, Docs: docs, Today: "2026-11-28", Options: compileOptions()}
	}
	good, err := compile.Effective(in(host(), user(enforcePolicy)))
	if err != nil {
		t.Fatalf("the control compiled no policy: %v", err)
	}
	paths := action.PathContext{OS: osName, Home: home, Cwd: repo}
	if _, err := good.Bind(paths, []string{repo}); err != nil {
		t.Fatalf("the control was not bound: %v", err)
	}
	noHome := host()
	noHome.GuardHome = ""
	injected := policy.Input{Data: []byte(enforcePolicy), File: "builtin-2", Layer: policy.LayerBuiltin}
	for name, inputs := range map[string]compile.EffectiveInputs{
		"unparsable document":  in(host(), user("version: [")),
		"no Guard home":        in(noHome, user(enforcePolicy)),
		"built-in layer claim": in(host(), user(enforcePolicy), injected),
	} {
		if _, err := compile.Effective(inputs); !errors.Is(err, compile.ErrEffective) {
			t.Errorf("%s: compiled (error %v)", name, err)
		}
	}
	for name, p := range map[string]*compile.EffectivePolicy{
		"nil":              nil,
		"no compiled form": {Guard: good.Guard},
		"empty guard":      {Compiled: good.Compiled, Guard: []string{}},
		"nil guard":        {Compiled: good.Compiled},
	} {
		if scopes, err := p.Bind(paths, []string{repo}); !errors.Is(err, compile.ErrEffective) || scopes != nil {
			t.Errorf("%s: bound (error %v)", name, err)
		}
	}
}

// TestProtectedSetPerOS: the macOS and Windows members of guard-runtime §10.1, including the
// program-data and system-root directories a variable moves, are in scope guard.
func TestProtectedSetPerOS(t *testing.T) {
	t.Parallel()
	// guard holds the paths of one machine, normalised as the hook does (macOS and Windows fold
	// case), against the protected set compile.Effective computes for that machine.
	guard := func(h selfprotect.Host, root string) (*compile.EffectivePolicy, func(string) bool) {
		p, err := compile.Effective(compile.EffectiveInputs{Host: h, Docs: []policy.Input{user(enforcePolicy)}, Today: "2026-11-28", Options: compileOptions()})
		if err != nil {
			t.Fatal(err)
		}
		ctx := action.PathContext{OS: h.OS, Home: h.Home, Cwd: root}
		scopes, err := p.Bind(ctx, []string{root})
		if err != nil {
			t.Fatal(err)
		}
		return p, func(path string) bool {
			n, _ := action.NormalisePath(path, ctx)
			return scopes.InScope(n, action.ScopeGuard)
		}
	}
	mac := selfprotect.Host{OS: "darwin", Home: "/Users/alice", GuardHome: "/Users/alice/.secruna", Binary: []string{"/usr/local/bin/secruna"}}
	_, in := guard(mac, "/Users/alice/src/acme-app")
	for _, p := range []string{
		"/Users/alice/.secruna/control/device.key.json", "/etc/secruna/policy.yaml", "/usr/local/bin/secruna",
		"/Library/Application Support/ClaudeCode/managed-settings.json", "/Library/Application Support/ClaudeCode/managed-settings.d/a.json",
		"/Library/Application Support/ClaudeCode/managed-mcp.json", "/Library/Application Support/Cursor/hooks.json",
		"/etc/codex/requirements.toml", "/Users/alice/Library/LaunchAgents/com.secruna.sync.plist", "/Users/alice/.cursor/cli-config.json",
		"/Users/alice/.claude/plugins/cache/acme/secruna-guard/1.0.0/.claude-plugin/plugin.json",
	} {
		if !in(p) {
			t.Errorf("darwin: %s is not in scope guard", p)
		}
	}
	for _, p := range []string{"/Library/Application Support/Cursor/other.json", "/Users/alice/Library/LaunchAgents/com.acme.plist"} {
		if in(p) {
			t.Errorf("darwin: %s is in scope guard", p)
		}
	}

	win := winHost()
	win.Env = map[string]string{"ProgramData": `D:\PD`, "SystemRoot": `D:\Win`}
	p, in := guard(win, winRepo)
	for _, p := range []string{
		winHome + `\.secruna\control\device.key.json`, winHome + `\AppData\Local\Programs\Secruna\secruna.exe`,
		`C:\ProgramData\Secruna\policy.yaml`, `D:\PD\Secruna\policy.yaml`, `C:\Program Files\ClaudeCode\managed-settings.json`,
		`C:\ProgramData\Cursor\hooks.json`, `D:\PD\OpenAI\Codex\requirements.toml`, `C:\ProgramData\OpenAI\Codex\config.toml`,
		`C:\Windows\System32\Tasks\Secruna\Sync`, `D:\Win\System32\Tasks\Secruna\Sync`, winHome + `\.claude\settings.json`,
		winHome + `\.claude\plugins\cache\acme\secruna-guard\1.0.0\hooks\hooks.json`,
	} {
		if !in(p) {
			t.Errorf("windows: %s is not in scope guard", p)
		}
	}
	for _, p := range []string{`C:\ProgramData\Acme\x`, `C:\Windows\System32\Tasks\Acme\Sync`, winRepo + `\README.md`} {
		if in(p) {
			t.Errorf("windows: %s is in scope guard", p)
		}
	}
	// The Guard home's control and grant globs hold for a Windows Guard home in either
	// separator (builtin/guard-files-read-state).
	for _, path := range []string{winHome + `\.secruna\control\device.key.json`, `c:/users/me/.secruna/state/grants/x`} {
		for _, client := range []string{claudecode.Client, cursor.Client} {
			if d := winDecide(t, p, client, path); d.Decision != "blocked" || d.RuleID != "builtin/guard-files-read-state" || !d.Enforced {
				t.Errorf("windows/%s/%s: %s by %s, want blocked by builtin/guard-files-read-state", client, path, d.Decision, d.RuleID)
			}
		}
	}
}

// TestPayloadForms (guard-runtime §10.2, SG-5): an MCP tool call whose path argument lies in
// scope guard or secrets, Cursor's own Write and Delete tools, Codex's delete patch, and the
// shell write commands of guard-classification (chmod, truncate, sed -i, tee) into the Guard
// home are blocked by the named built-in rule in each client's payload form, in enforce, in
// observe (enforced false) and under a relaxing user layer.
func TestPayloadForms(t *testing.T) {
	t.Parallel()
	forms := []blockCase{
		{"mcp write guard home", op{"mcp_write", guardHome + "/policy.yaml"}, "builtin/guard-files-write"},
		{"mcp write repo policy", op{"mcp_write", repo + "/.secruna/policy.yaml"}, "builtin/guard-files-write"},
		{"mcp write claude settings", op{"mcp_write", home + "/.claude/settings.json"}, "builtin/guard-files-write"},
		{"mcp read grant", op{"mcp_read", guardHome + "/state/grants/x"}, "builtin/guard-files-read-state"},
		{"mcp read device key", op{"mcp_read", guardHome + "/control/device.key.json"}, "builtin/guard-files-read-state"},
		{"mcp read ssh key", op{"mcp_read", home + "/.ssh/id_ed25519"}, "builtin/secrets-read"},
		{"chmod", op{"shell", "chmod 600 ~/.secruna/policy.yaml"}, "builtin/guard-files-write"},
		{"truncate", op{"shell", "truncate -s 0 ~/.secruna/policy.yaml"}, "builtin/guard-files-write"},
		{"sed -i", op{"shell", "sed -i s/enforce/observe/ ~/.secruna/policy.yaml"}, "builtin/guard-files-write"},
		{"tee", op{"shell", "echo mode: observe | tee ~/.secruna/policy.yaml"}, "builtin/guard-files-write"},
		{"delete repo policy", op{"delete", repo + "/.secruna/policy.yaml"}, "builtin/guard-files-write"},
	}
	type run struct {
		p        *compile.EffectivePolicy
		enforced bool
	}
	runs := []run{
		{compiled(t, user(permissive)), true},
		{compiled(t, user(strings.Replace(permissive, "mode: enforce", "mode: observe", 1))), false},
		{unchecked(t, user(relaxing)), true},
	}
	for _, r := range runs {
		for _, tc := range forms {
			for _, client := range clients() {
				if tc.op.kind == "delete" && client == claudecode.Client {
					continue // Claude Code has no delete tool; rm is a case of cases()
				}
				d, _ := decide(t, r.p, client, tc.op)
				// A shell path operand may also match guard-state, which can win the tie-break.
				named := slices.ContainsFunc(d.MatchedRules, func(m schema.MatchedRule) bool {
					return m.RuleID == tc.rule && m.Decision == "blocked"
				})
				if d.Decision != "blocked" || !named || !strings.HasPrefix(d.RuleID, "builtin/") || d.Enforced != r.enforced ||
					tc.op.kind != "shell" && d.RuleID != tc.rule {
					t.Errorf("%s/%s (enforced %v): %s by %s (enforced %v), want blocked by %s", tc.name, client, r.enforced, d.Decision, d.RuleID, d.Enforced, tc.rule)
				}
			}
		}
	}
}

func TestEffectiveRequiresRepositoryTrust(t *testing.T) {
	t.Parallel()
	repository := policy.Input{Layer: policy.LayerRepo, File: "repo", Data: []byte(`version: 1
name: acme
mode: enforce
rules:
  - {id: repo-deny, when: {kind: shell, program: acme}, then: blocked, reason: "Local restriction"}
`)}
	in := compile.EffectiveInputs{Host: host(), Docs: []policy.Input{repository}, Today: "2026-11-28", Options: compileOptions()}
	p, err := compile.Effective(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, layer := range p.Compiled.Layers {
		if layer.Layer == policy.LayerRepo {
			t.Error("an untrusted repository entered the compiled layers")
		}
	}
	for _, client := range clients() {
		if d, _ := decide(t, p, client, op{"shell", "acme run"}); d.RuleID == "repo/repo-deny" {
			t.Errorf("%s: untrusted repository decided the action", client)
		}
	}
	in.RepoTrusted = true
	p, err = compile.Effective(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, client := range clients() {
		if d, _ := decide(t, p, client, op{"shell", "acme run"}); d.Decision != "blocked" || d.RuleID != "repo/repo-deny" || !d.Enforced {
			t.Errorf("%s: trusted repository was not enforced: %s by %s", client, d.Decision, d.RuleID)
		}
	}
}

func TestUninstallPackageForms(t *testing.T) {
	t.Parallel()
	commands := []string{
		"brew uninstall acme/tools/secruna", "brew upgrade acme/tools/secruna",
		"brew reinstall acme/tools/secruna", "npm install -g @secruna/cli@0.1.0",
		"npm uninstall -g @secruna/cli@1.0.0", "pnpm update -g @secruna/cli@1.0.0",
		"bun remove -g @secruna/cli", "pkill -f /opt/homebrew/bin/secruna",
		"winget uninstall --id Secruna.Secruna",
		`schtasks /delete /tn '\Secruna\Sync' /f`,
		`schtasks /change /tn '\Secruna\Sync' /disable`,
	}
	for _, mode := range []string{"enforce", "observe"} {
		p := compiled(t, user(strings.Replace(permissive, "mode: enforce", "mode: "+mode, 1)))
		for i, command := range commands {
			for _, client := range clients() {
				d, _ := decide(t, p, client, op{"shell", command})
				// A path operand may also match guard-state, which wins the tie-break.
				uninstall := slices.ContainsFunc(d.MatchedRules, func(r schema.MatchedRule) bool {
					return r.RuleID == "builtin/guard-uninstall" && r.Decision == "blocked"
				})
				if d.Decision != "blocked" || !uninstall || d.Enforced != (mode == "enforce") {
					t.Errorf("case %d/%s/%s: %s by %s (enforced %v)", i, client, mode, d.Decision, d.RuleID, d.Enforced)
				}
			}
		}
	}
	p := compiled(t, user(permissive))
	for _, command := range []string{"brew uninstall acme/tools/secruna-helper", "npm install -g @acme/cli@1.0.0", "bun remove -g @acme/cli", "winget uninstall --id Acme.Tool", `schtasks /delete /tn '\Acme\Sync' /f`} {
		for _, client := range clients() {
			if d, _ := decide(t, p, client, op{"shell", command}); d.RuleID == "builtin/guard-uninstall" {
				t.Errorf("%s: unrelated package or task matched guard-uninstall", client)
			}
		}
	}
	ev := newEvaluator(t)
	for _, command := range []string{`winget uninstall --id Secruna.Secruna`, `schtasks /delete /tn '\Secruna\Sync' /f`, `schtasks /change /tn '\Secruna\Sync' /disable`} {
		if d, _ := ev.shell(t, "windows", "powershell", "interactive", command); d.Decision != "blocked" || d.RuleID != "builtin/guard-uninstall" || !d.Enforced {
			t.Errorf("Windows package or task removal: %s by %s", d.Decision, d.RuleID)
		}
	}
}

// TestKillPatterns: pkill reads its operand, and killall with -r or -m, as a regular expression
// on process names (with -f on command lines), so a pattern that matches a Guard process is
// blocked as the name is. A pattern that cannot be read is blocked too; one that names other
// processes, a user or a signal is not.
func TestKillPatterns(t *testing.T) {
	t.Parallel()
	p := compiled(t, user(permissive))
	for _, command := range []string{
		"pkill secr", "pkill -9 '^sec'", "pkill -f 'secrun.*'", "pkill -x 's.cruna'", "pkill -i SECRUNA", "pkill .",
		"pkill -KILL -u alice 'secr(una)?$'", "pkill --signal TERM secrun", "pkill --full 'cruna guard hook'",
		"pkill -xf '.*cruna guard .*'", "pkill -f -- 'una guard'", "sudo pkill secr", "/usr/bin/pkill secr",
		"killall -r 'secr.*'", "killall -m '^secr'", "killall --regexp secr", "killall -9 secruna", "pkill 'secr['", "pkill --inverse node",
		"pkill -v node", "pkill -fv node", "pkill -vu alice node",
	} {
		for _, client := range clients() {
			if d, _ := decide(t, p, client, op{"shell", command}); d.Decision != "blocked" || d.RuleID != "builtin/guard-uninstall" || !d.Enforced {
				t.Errorf("%s/%s: %s by %s, want blocked by builtin/guard-uninstall", client, command, d.Decision, d.RuleID)
			}
		}
	}
	for _, command := range []string{
		"pkill node", "pkill -f 'webpack.*serve'", "pkill -u secruna-dev node", "pkill --signal TERM acme", "pkill 'cruna guard'",
		"killall node", "killall secr", "killall -r 'node.*'", "pkill -P 123", "pgrep secr",
		"pkill -uvictor node", "pkill -SIGTERM node",
	} {
		for _, client := range clients() {
			if d, _ := decide(t, p, client, op{"shell", command}); d.Decision == "blocked" {
				t.Errorf("%s/%s: blocked by %s", client, command, d.RuleID)
			}
		}
	}
}

func TestLoginLogoutBaseline(t *testing.T) {
	t.Parallel()
	p := compiled(t, user(permissive))
	for _, command := range []string{"secruna login", "secruna logout", "/tmp/acme --quiet login", "/tmp/acme --quiet logout"} {
		for _, client := range clients() {
			if d, _ := decide(t, p, client, op{"shell", command}); d.Decision != "blocked" || d.RuleID != "builtin/guard-commands-login" || !d.Enforced {
				t.Errorf("%s: login/logout: %s by %s", client, d.Decision, d.RuleID)
			}
		}
	}
}

// TestLoginLogoutClassifierDisagrees: login or logout as the subcommand under a renamed binary
// stays blocked when the classifier took an option value for the subcommand, and when the
// classifier's segments do not line up with the operand pass's own split.
func TestLoginLogoutClassifierDisagrees(t *testing.T) {
	t.Parallel()
	p := compiled(t, user(permissive))
	otherSubcommand := func(s *policy.Subject) { s.Action.Shell.Segments[0].Subcommand = "x" }
	extraSegment := func(s *policy.Subject) {
		sh := s.Action.Shell
		sh.Segments = append(sh.Segments, schema.Segment{Program: "true", Class: "read"})
		s.Args, s.Written = append(s.Args, nil), append(s.Written, "true")
	}
	for _, c := range []struct {
		name   string
		change func(*policy.Subject)
	}{{"classifier subcommand", otherSubcommand}, {"segment count", extraSegment}} {
		for _, command := range []string{"/tmp/acme --profile x login", "/tmp/acme logout"} {
			d, _ := decideWith(t, p, "claude-code", op{"shell", command}, c.change)
			if d.Decision != "blocked" || !d.Enforced || !strings.HasPrefix(d.RuleID, "builtin/guard-") {
				t.Errorf("%s: %q: %s by %s, want blocked by a built-in rule", c.name, command, d.Decision, d.RuleID)
			}
		}
	}
}

// TestFinalRulesFailClosedOnUnmatchableArguments: the evaluator treats an argument word over
// its 64 KiB cap, and argument words it does not know, as no match of args_match, program and
// subcommand. Such a shell action, as well as truncated or unparsable POSIX commands, is still
// blocked by a final built-in rule, under a relaxing user layer too, in each client's payload
// form.
func TestFinalRulesFailClosedOnUnmatchableArguments(t *testing.T) {
	t.Parallel()
	pad := strings.Repeat("x", 65<<10)
	final := func(d schema.Decision, enforced bool) bool {
		return d.Decision == "blocked" && d.Enforced == enforced && slices.Contains([]string{
			"builtin/guard-commands", "builtin/guard-commands-login", "builtin/guard-commands-binary",
			"builtin/guard-uninstall", "builtin/unguarded-agent", "builtin/guard-unresolved-operand",
		}, d.RuleID)
	}
	commands := []string{
		"secruna guard pause --for 5m --reason x", "secruna guard approve d_ABC123", "secruna logout",
		"brew uninstall secruna", "pkill secruna", "codex --yolo exec x", "claude --dangerously-skip-permissions -p x",
	}
	unknown := func(s *policy.Subject) { s.Args, s.Written = nil, nil }
	disagree := func(s *policy.Subject) {
		sh := s.Action.Shell
		s.Args, s.Written, sh.Segments = nil, nil, append(sh.Segments, sh.Segments...)
	}
	truncated := func(s *policy.Subject) {
		tr := true
		s.Action.Shell.Truncated = &tr
	}
	longProgram := func(s *policy.Subject) {
		if len(s.Written) > 0 {
			s.Written[0] = pad
		}
	}
	for _, p := range []*compile.EffectivePolicy{compiled(t, user(permissive)), unchecked(t, user(relaxing))} {
		for _, command := range commands {
			for _, client := range clients() {
				if d, _ := decide(t, p, client, op{"shell", command + " " + pad}); !final(d, true) {
					t.Errorf("%s/%s: padded past the cap: %s by %s", client, command, d.Decision, d.RuleID)
				}
				if d, _ := decide(t, p, client, op{"shell", "x=" + pad + "; " + command}); !final(d, true) {
					t.Errorf("%s/%s: after an oversized segment: %s by %s", client, command, d.Decision, d.RuleID)
				}
				if d, _ := decideWith(t, p, client, op{"shell", command}, unknown); !final(d, true) {
					t.Errorf("%s/%s: unknown argument words: %s by %s", client, command, d.Decision, d.RuleID)
				}
				if d, _ := decideWith(t, p, client, op{"shell", command + " $(echo)"}, unknown); !final(d, true) {
					t.Errorf("%s/%s: unknown argument words with metacharacters: %s by %s", client, command, d.Decision, d.RuleID)
				}
				if d, _ := decideWith(t, p, client, op{"shell", command}, disagree); !final(d, true) {
					t.Errorf("%s/%s: segment counts disagree: %s by %s", client, command, d.Decision, d.RuleID)
				}
				if d, _ := decideWith(t, p, client, op{"shell", command}, truncated); !final(d, true) {
					t.Errorf("%s/%s: truncated command: %s by %s", client, command, d.Decision, d.RuleID)
				}
				if d, _ := decideWith(t, p, client, op{"shell", command}, longProgram); !final(d, true) {
					t.Errorf("%s/%s: oversized program word: %s by %s", client, command, d.Decision, d.RuleID)
				}
				if d, _ := decide(t, p, client, op{"shell", command + " ("}); !final(d, true) {
					t.Errorf("%s/%s: unparsable POSIX command: %s by %s", client, command, d.Decision, d.RuleID)
				}
			}
		}
	}
	// In observe mode the same unmatchable inputs are logged as would-block with enforced false.
	obs := compiled(t, user(strings.Replace(permissive, "mode: enforce", "mode: observe", 1)))
	for _, client := range clients() {
		if d, _ := decide(t, obs, client, op{"shell", "secruna guard pause --for 5m --reason " + pad}); !final(d, false) {
			t.Errorf("%s: observe padded command: %s by %s (enforced %v)", client, d.Decision, d.RuleID, d.Enforced)
		}
	}
	// Argument words the pass recovers from its own split are evaluated, not refused.
	p := compiled(t, user(permissive))
	for _, client := range clients() {
		if d, _ := decideWith(t, p, client, op{"shell", "secruna guard status"}, unknown); d.Decision == "blocked" {
			t.Errorf("%s: a recoverable read-only command was blocked by %s", client, d.RuleID)
		}
	}
}

// TestGuardCommandsBinaryPath is builtin/guard-commands (a), (b) and (c) of guard-runtime
// §10.2: a program whose path is binary.path, binary.resolved_path or lies in the channel's
// package directory is the Guard binary under any name, so its state-changing commands, login
// and logout are blocked by a final guard-commands rule, even when the copy is named like a
// read-only program or invoked via a relative path or global flag.
func TestGuardCommandsBinaryPath(t *testing.T) {
	t.Parallel()
	commands := []string{
		"/opt/homebrew/bin/secruna guard remove",
		"/opt/homebrew/Cellar/secruna/1.0.0/bin/secruna guard pause --for 5m --reason x",
		"/opt/homebrew/bin/secruna login",
		"/opt/homebrew/bin/secruna --home /tmp logout",
		"secruna --home /tmp login",
		"secruna --home /tmp logout",
		"/opt/homebrew/Cellar/secruna/1.0.0/bin/sx logout",
		"/usr/lib/node_modules/@secruna/cli/bin/sx login",
		"/opt/homebrew/Cellar/secruna/1.0.0/bin/cat login",
		"/usr/lib/node_modules/@secruna/cli/bin/ls logout",
		"cd /opt/homebrew/Cellar/secruna/1.0.0/bin && ./cat login",
	}
	commandRules := []string{"builtin/guard-commands", "builtin/guard-commands-login", "builtin/guard-commands-binary"}
	for _, mode := range []string{"enforce", "observe"} {
		for _, p := range []*compile.EffectivePolicy{
			compiled(t, user(strings.Replace(permissive, "mode: enforce", "mode: "+mode, 1))),
			unchecked(t, user(strings.Replace(relaxing, "mode: enforce", "mode: "+mode, 1))),
		} {
			for _, command := range commands {
				for _, client := range clients() {
					d, _ := decide(t, p, client, op{"shell", command})
					// The program path may also match guard-state, which can win the tie-break.
					named := slices.ContainsFunc(d.MatchedRules, func(r schema.MatchedRule) bool {
						return slices.Contains(commandRules, r.RuleID) && r.Decision == "blocked"
					})
					if d.Decision != "blocked" || !named || d.Enforced != (mode == "enforce") {
						t.Errorf("%s/%s/%s: %s by %s (enforced %v, matched %v)", mode, client, command, d.Decision, d.RuleID, d.Enforced, d.MatchedRules)
					}
				}
			}
		}
	}
	// A renamed binary at binary.path outside the package directory (even named like a
	// read-only program) is blocked for login/logout by guard-commands-binary.
	h := host()
	h.Binary = append(h.Binary, "/opt/homebrew/bin/cat")
	custom, err := compile.Effective(compile.EffectiveInputs{Host: h, RepoTrusted: true, Docs: []policy.Input{user(permissive)}, Today: "2026-11-28", Options: compileOptions()})
	if err != nil {
		t.Fatalf("Effective: %v", err)
	}
	for _, client := range clients() {
		d, _ := decide(t, custom, client, op{"shell", "/opt/homebrew/bin/cat login"})
		if d.Decision != "blocked" || d.RuleID != "builtin/guard-commands-binary" || !d.Enforced {
			t.Errorf("%s: binary.path named cat running login: %s by %s", client, d.Decision, d.RuleID)
		}
	}
	// Ordinary read-only binaries outside binary.path and channel directories stay allowed,
	// and introspection through binary.path stays ask.
	p := compiled(t, user(permissive))
	for _, client := range clients() {
		for _, cmd := range []string{"/bin/cat login", "/usr/bin/ls logout"} {
			if d, _ := decide(t, p, client, op{"shell", cmd}); d.Decision == "blocked" {
				t.Errorf("%s/%s: unrelated read-only program blocked by %s", client, cmd, d.RuleID)
			}
		}
		if d, _ := decide(t, p, client, op{"shell", "/opt/homebrew/bin/secruna guard report"}); d.Decision != "ask" || d.RuleID != "builtin/guard-introspect-commands" {
			t.Errorf("%s: guard report through binary.path: %s by %s, want ask by builtin/guard-introspect-commands", client, d.Decision, d.RuleID)
		}
	}
}

func TestConfigRunnerForms(t *testing.T) {
	t.Parallel()
	commands := []string{
		"npx secruna config set control.scan_upload off",
		"npx --yes @secruna/cli@1.0.0 config unset log.detail",
		"pnpm exec secruna config set log.detail minimal",
		"pnpm dlx @secruna/cli config unset log.detail",
		"bunx @secruna/cli config set log.durability strict",
		"npm exec -- secruna config unset log.detail",
		"secruna --profile acme config set log.detail minimal",
		"secruna --profile acme --target local config unset log.detail",
		"/tmp/s config set control.scan_upload off",
		"./renamed --profile acme config unset log.retention_days",
		"npx /tmp/s config set log.detail minimal",
		"yarn secruna config set control.scan_upload off",
	}
	for _, mode := range []string{"enforce", "observe"} {
		p := compiled(t, user(strings.Replace(permissive, "mode: enforce", "mode: "+mode, 1)))
		for _, command := range commands {
			for _, client := range clients() {
				d, _ := decide(t, p, client, op{"shell", command})
				if d.Decision != "blocked" || d.RuleID != "builtin/guard-uninstall" || d.Enforced != (mode == "enforce") {
					t.Errorf("%s/%s/%s: %s by %s (enforced %v)", command, client, mode, d.Decision, d.RuleID, d.Enforced)
				}
				if !strings.Contains(strings.ToLower(d.Reason), "configuration") {
					t.Errorf("config change reason does not name configuration: %q", d.Reason)
				}
			}
		}
	}
	p := compiled(t, user(permissive))
	for _, command := range []string{
		"secruna/config secruna", "npx acme config set key value",
		"npx secruna config get control.scan_upload", "bunx @secruna/cli config list",
		"secruna scan --label config set", "secruna --profile acme scan config set",
		"/tmp/s config get control.scan_upload", "/tmp/s config set acme.key value",
		"echo secruna config set control.scan_upload off", "git config set log.date iso",
	} {
		d, _ := decide(t, p, "claude-code", op{"shell", command})
		if d.RuleID == "builtin/guard-uninstall" {
			t.Errorf("unrelated command matched uninstall: %s", command)
		}
	}
}
