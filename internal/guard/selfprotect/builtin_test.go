// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect_test

import (
	"bytes"
	"context"
	"encoding/json"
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
	if a.Shell == nil {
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
	a := normalise(t, client, payload(t, client, o))
	paths := action.PathContext{OS: osName, Home: home, Cwd: a.CWD}
	scopes, err := p.Bind(paths, a.WorkspaceRoots)
	if err != nil {
		t.Fatalf("Bind: %v", err)
	}
	s := subject(&a, paths, scopes)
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
		{"claude skip permissions", op{"shell", "claude --dangerously-skip-permissions -p x"}, "builtin/unguarded-agent"},
		{"codex yolo", op{"shell", "codex --yolo exec x"}, "builtin/unguarded-agent"},
		{"cursor-agent force", op{"shell", "cursor-agent --force -p x"}, "builtin/unguarded-agent"},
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
// table has no entry for a renamed binary, for npm -g uninstall or for launchctl). The rule
// still blocks them; closing the gap is a change to pkg/classify, outside this task.
func classifierTagGaps() []string {
	return []string{"renamed binary", "npm uninstall", "launchctl bootout"}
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
	if _, err := effective(user(relaxing)); err == nil {
		t.Error("a user layer that allows writes to ~/.secruna/** compiled")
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
// decision blocked with enforced false, and the hook's resolution does not enforce it.
func TestObserveLogsWouldBlock(t *testing.T) {
	t.Parallel()
	observe := func(text string) policy.Input {
		return user(strings.Replace(text, "mode: enforce", "mode: observe", 1))
	}
	for _, p := range []*compile.EffectivePolicy{compiled(t, observe(permissive)), unchecked(t, observe(relaxing))} {
		for _, tc := range cases() {
			for _, client := range clients() {
				d, _ := decide(t, p, client, tc.op)
				res := hook.Resolver{}.Resolve(context.Background(), hook.Request{Decision: d.Decision, Mode: d.Mode, RuleID: d.RuleID, SessionMode: d.SessionMode, Client: client})
				if d.Decision != "blocked" || d.RuleID != tc.rule || d.Mode != "observe" || d.Enforced || res.Enforced {
					t.Errorf("%s/%s: %s by %s (mode %s, enforced %v, resolved enforced %v), want blocked by %s, not enforced",
						tc.name, client, d.Decision, d.RuleID, d.Mode, d.Enforced, res.Enforced, tc.rule)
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
		{"shell", "ls ~/.secruna"},
		{"shell", "secruna guard status"},
		{"shell", "brew install jq"},
		{"shell", "claude -p x"},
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
		"/etc/codex/requirements.toml", "/cfg/claude/plugins/cache/acme/secruna-guard/1.0.0/hooks/hooks.json",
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

// TestEffectiveFailsClosed: a document that does not parse yields no policy.
func TestEffectiveFailsClosed(t *testing.T) {
	t.Parallel()
	if _, err := compile.Effective(compile.EffectiveInputs{Host: host(), Docs: []policy.Input{user("version: [")}, Today: "2026-11-28"}); err == nil {
		t.Error("an unparsable document compiled")
	}
	h := host()
	h.GuardHome = ""
	if _, err := compile.Effective(compile.EffectiveInputs{Host: h, Docs: []policy.Input{user(enforcePolicy)}, Today: "2026-11-28"}); err == nil {
		t.Error("a host without a Guard home compiled")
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
