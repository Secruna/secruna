// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

// machine is one operating system of the conformance vectors: its host, its path context and
// the workspace the agent works in.
type machine struct {
	host  selfprotect.Host
	paths action.PathContext
	repo  string
}

// machines are the POSIX machine of builtin_test.go and a Windows machine with the same
// layout. The Windows paths do not exist on the test host.
func machines() map[string]machine {
	win := `C:\Users\alice`
	return map[string]machine{
		"linux": {host: host(), paths: action.PathContext{OS: osName, Home: home, Cwd: repo}, repo: repo},
		"windows": {
			host:  selfprotect.Host{OS: "windows", Home: win, GuardHome: win + `\.secruna`},
			paths: action.PathContext{OS: "windows", Home: win, Cwd: win + `\src\acme-app`, Env: map[string]string{"USERPROFILE": win}},
			repo:  win + `\src\acme-app`,
		},
	}
}

// evaluator holds the effective policy per machine: the built-in layer and the permissive user
// layer, so that only self-protection can make a decision other than auto. Bind writes into
// the compiled policy, so mu serialises binding and evaluation.
type evaluator struct {
	mu       sync.Mutex
	policies map[string]*compile.EffectivePolicy
}

func newEvaluator(t *testing.T) *evaluator {
	t.Helper()
	e := &evaluator{policies: map[string]*compile.EffectivePolicy{}}
	for osName, m := range machines() {
		p, err := compile.Effective(compile.EffectiveInputs{Host: m.host, Docs: []policy.Input{user(permissive)}, Today: "2026-11-28", Options: compileOptions()})
		if err != nil {
			t.Fatalf("Effective(%s): %v", osName, err)
		}
		e.policies[osName] = p
	}
	return e
}

// shell runs a shell command through the hook's steps on the machine: the action of a client,
// the classifier for the POSIX dialect, the operand pass, the evaluation.
func (e *evaluator) shell(t *testing.T, osName, dialect, session, cmd string) (schema.Decision, []selfprotect.Operand) {
	t.Helper()
	m, p := machines()[osName], e.policies[osName]
	a := action.Action{
		Kind: "shell", Client: "claude-code", NativeTool: "Bash", CWD: m.paths.Cwd, WorkspaceRoots: []string{m.repo},
		Session: schema.Session{Mode: session}, Shell: &schema.ActionShell{Command: cmd, Dialect: dialect, Class: "unknown"},
	}
	if dialect != "posix" {
		a.Shell.ParseError, a.PathsUnresolved = "dialect", true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	scopes, err := p.Bind(m.paths, a.WorkspaceRoots)
	if err != nil {
		t.Fatalf("Bind: %v", err)
	}
	s := policy.Subject{Action: &a}
	if dialect == "posix" {
		s = subject(&a, m.paths, scopes)
	}
	ops := selfprotect.MarkOperands(&s, m.paths, scopes)
	return p.Compiled.Evaluate(s), ops
}

// vector is one line of testdata/conformance/selfprotect/operands.jsonl.
type vector struct {
	ID      string `json:"id"`
	Origin  string `json:"origin"`
	Why     string `json:"why"`
	OS      string `json:"os"`
	Dialect string `json:"dialect"`
	Session string `json:"session"`
	Cmd     string `json:"cmd"`
	Expect  struct {
		Decision string `json:"decision"`
		RuleID   string `json:"rule_id"`
		Role     string `json:"role"`
	} `json:"expect"`
}

func vectors(t *testing.T) []vector {
	t.Helper()
	data, err := os.ReadFile("../../../testdata/conformance/selfprotect/operands.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var out []vector
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Bytes()
		if bytes.HasPrefix(line, []byte(`{"provenance"`)) || len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var v vector
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		if v.Dialect == "" {
			v.Dialect = "posix"
		}
		if v.Session == "" {
			v.Session = "interactive"
		}
		out = append(out, v)
	}
	if len(out) < 60 {
		t.Fatalf("%d vectors, want at least 60", len(out))
	}
	return out
}

// TestOperandVectors is acceptance criterion 1 (SEC-25) and the vectors of criterion 2
// (SEC-37): every vector gives its decision and rule, and the operand of the stated role is
// found in scope guard.
func TestOperandVectors(t *testing.T) {
	t.Parallel()
	ev := newEvaluator(t)
	for _, v := range vectors(t) {
		t.Run(v.ID, func(t *testing.T) {
			t.Parallel()
			d, ops := ev.shell(t, v.OS, v.Dialect, v.Session, v.Cmd)
			if d.Decision != v.Expect.Decision || v.Expect.RuleID != "" && d.RuleID != v.Expect.RuleID {
				t.Errorf("%q: %s by %s, want %s by %q", v.Cmd, d.Decision, d.RuleID, v.Expect.Decision, v.Expect.RuleID)
			}
			if v.Expect.Decision == "blocked" && !strings.HasPrefix(d.RuleID, "builtin/") {
				t.Errorf("%q: blocked by %s, not by self-protection", v.Cmd, d.RuleID)
			}
			if v.Expect.Role != "" && !slices.ContainsFunc(ops, func(o selfprotect.Operand) bool { return o.Role == v.Expect.Role }) {
				t.Errorf("%q: operands %+v lack the role %s", v.Cmd, ops, v.Expect.Role)
			}
			// A block that the operand pass owns: the operand of the role is not exempt, so the
			// pass blocks it even where a path rule (guard-files-write) decides first.
			own := v.Expect.Decision == "blocked" && v.Expect.Role != "" && v.Expect.RuleID != "builtin/guard-files-read-state"
			if own && !slices.ContainsFunc(ops, func(o selfprotect.Operand) bool { return o.Role == v.Expect.Role && !o.Exempt }) {
				t.Errorf("%q: the operand pass exempts every %s operand of %+v", v.Cmd, v.Expect.Role, ops)
			}
		})
	}
}

// TestAgentReadsPolicy is acceptance criterion 2: cat ~/.secruna/policy.yaml by an agent is
// ask in an interactive session and blocked in an unattended one, on every client.
func TestAgentReadsPolicy(t *testing.T) {
	t.Parallel()
	ev := newEvaluator(t)
	for _, mode := range []struct{ session, want string }{{"interactive", "ask"}, {"unattended", "blocked"}} {
		d, _ := ev.shell(t, "linux", "posix", mode.session, "cat ~/.secruna/policy.yaml")
		if d.Decision != mode.want || d.RuleID != "builtin/guard-introspect" {
			t.Errorf("%s: %s by %s, want %s by builtin/guard-introspect", mode.session, d.Decision, d.RuleID, mode.want)
		}
	}
	p := compiled(t, user(permissive))
	for _, client := range clients() {
		d, _ := decide(t, p, client, op{"read", guardHome + "/policy.yaml"})
		if d.Decision != "ask" || d.RuleID != "builtin/guard-introspect" {
			t.Errorf("%s: read of the policy is %s by %s, want ask by builtin/guard-introspect", client, d.Decision, d.RuleID)
		}
	}
}

// TestRepositoryLayerCannotRelax is acceptance criterion 3: a repository layer that relaxes
// builtin/guard-state or builtin/guard-introspect, by name or by an overlapping rule that
// allows, fails validation, so no policy is compiled from it.
func TestRepositoryLayerCannotRelax(t *testing.T) {
	t.Parallel()
	head := "version: 1\nname: acme-app\nrules:\n"
	for name, rule := range map[string]string{
		"relaxes guard-state":                 `  - {id: r, relaxes: guard-state, when: {kind: shell}, then: auto, reason: "relax"}`,
		"relaxes guard-introspect":            `  - {id: r, relaxes: guard-introspect, when: {kind: file_read}, then: auto, reason: "relax"}`,
		"relaxes guard-introspect-commands":   `  - {id: r, relaxes: guard-introspect-commands, when: {kind: shell}, then: auto, reason: "relax"}`,
		"overlaps guard-state":                `  - {id: r, when: {kind: shell, path_any_in: [guard]}, then: auto, reason: "relax"}`,
		"overlaps guard-introspect via shell": `  - {id: r, when: {kind: [file_read, shell], path_glob: ["~/.secruna/policy.yaml"]}, then: auto, reason: "relax"}`,
		"exception on guard-state":            "exceptions:\n  - {id: x, relaxes: guard-state, when: {kind: shell}, then: auto, reason: relax, expires: \"2026-12-01\"}\n",
	} {
		text := head + rule + "\n"
		if strings.HasPrefix(rule, "exceptions:") {
			text = "version: 1\nname: acme-app\n" + rule
		}
		in := policy.Input{Data: []byte(text), File: "repo-0-policy", Layer: policy.LayerRepo}
		if _, err := effective(in); err == nil {
			t.Errorf("%s: the repository layer compiled", name)
		}
	}
	// A repository rule that allows reads of the policy file without naming the built-in rule is
	// valid, and changes nothing: the stricter built-in ask wins.
	allow := "version: 1\nname: acme-app\nrules:\n  - {id: r, when: {kind: file_read, path_glob: [\"~/.secruna/**\"]}, then: auto, reason: \"relax\"}\n"
	p := compiled(t, policy.Input{Data: []byte(allow), File: "repo-0-policy", Layer: policy.LayerRepo})
	for _, client := range clients() {
		if d, _ := decide(t, p, client, op{"read", guardHome + "/policy.yaml"}); d.Decision != "ask" || d.RuleID != "builtin/guard-introspect" {
			t.Errorf("%s: an allowing repository rule made the read %s by %s", client, d.Decision, d.RuleID)
		}
	}
	// Every rule of this task is in the built-in layer; guard-state is final.
	doc, err := selfprotect.Builtin(host())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"guard-state": true, "guard-introspect": false, "guard-introspect-commands": false}
	for _, r := range doc.Rules {
		if final, ok := want[r.ID]; ok {
			delete(want, r.ID)
			if r.Final != final {
				t.Errorf("builtin/%s: final %t, want %t (guard-runtime.md §10.2)", r.ID, r.Final, final)
			}
		}
	}
	if len(want) > 0 {
		t.Errorf("built-in rules missing: %v", want)
	}
}

// TestLowerLayersCannotAllowIntrospection: settings.allow_agent_introspection belongs to the
// organisation and system layers (SEC-37). The same document compiles there and is refused in
// every layer below, so a repository cannot use the setting to relax builtin/guard-introspect.
func TestLowerLayersCannotAllowIntrospection(t *testing.T) {
	t.Parallel()
	const text = "version: 1\nname: acme\nmode: enforce\nsettings: {allow_agent_introspection: true}\n"
	for layer, valid := range map[policy.Layer]bool{
		policy.LayerSystem: true, policy.LayerOrg: true,
		policy.LayerTeam: false, policy.LayerRepo: false, policy.LayerUser: false,
	} {
		_, err := effective(policy.Input{Data: []byte(text), File: "policy", Layer: layer})
		if (err == nil) != valid {
			t.Errorf("%s: error %v, want valid %t", layer, err, valid)
		}
	}
}

// FuzzMarkOperands: any command in either dialect is split without a panic, and every operand
// the pass reports lies in scope guard and is in the action's paths.
func FuzzMarkOperands(f *testing.F) {
	for _, seed := range []string{"cp a ~/.secruna/p", `cmd /c "copy a %USERPROFILE%\.secruna\p"`, "powershell -c \"x > y\"", "a 'b", ">>>", "|&;()"} {
		f.Add(seed, true)
		f.Add(seed, false)
	}
	m := machines()["windows"]
	guard, err := selfprotect.Protected(m.host)
	if err != nil {
		f.Fatal(err)
	}
	scopes, err := action.NewScopes(m.paths, []string{m.repo}, guard)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, cmd string, powershell bool) {
		dialect := map[bool]string{true: "powershell", false: "posix"}[powershell]
		a := action.Action{Kind: "shell", CWD: m.paths.Cwd, Shell: &schema.ActionShell{Command: cmd, Dialect: dialect}}
		s := policy.Subject{Action: &a}
		for _, o := range selfprotect.MarkOperands(&s, m.paths, scopes) {
			if !scopes.InScope(o.Path, action.ScopeGuard) || !slices.ContainsFunc(a.Paths, func(p schema.PathRef) bool { return p.Path == o.Path }) && !o.Exempt {
				t.Errorf("%q: operand %+v outside the scope or missing from the paths", cmd, o)
			}
		}
		if len(s.Args) != len(a.Shell.Segments) {
			t.Errorf("%q: %d argument lists for %d segments", cmd, len(s.Args), len(a.Shell.Segments))
		}
	})
}

// TestReadOnlyListIsReviewed is acceptance criterion 4: the read-only list is data, every entry
// carries a reviewer note, and no program that guard-runtime §10.6 names as blocked is on it.
func TestReadOnlyListIsReviewed(t *testing.T) {
	t.Parallel()
	list := selfprotect.ReadOnly()
	if len(list) == 0 {
		t.Fatal("the read-only list is empty")
	}
	blocked := []string{"ln", "mv", "cp", "rsync", "tar", "unzip", "install", "dd", "tee", "truncate", "chmod", "chown", "chflags", "setfacl", "sed", "perl", "vi", "vim", "nano", "emacs", "copy-item", "move-item", "set-content", "out-file", "expand-archive", "new-item", "copy", "move", "mklink", "robocopy"}
	for i, e := range list {
		if len(strings.Fields(e.Note)) < 4 {
			t.Errorf("entry %d %v: the reviewer note %q is missing or too short", i, e.Programs, e.Note)
		}
		if len(e.Programs) == 0 {
			t.Errorf("entry %d: no program", i)
		}
		for _, p := range e.Programs {
			if slices.Contains(blocked, strings.ToLower(p)) {
				t.Errorf("entry %d: %s writes and must not be on the read-only list", i, p)
			}
		}
	}
}
