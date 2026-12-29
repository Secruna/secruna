// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/sign/keysets"
)

// fakeProc is one process of a fake tree.
type fakeProc struct {
	args   []string
	parent int
}

// fakeTree is a process tree held in memory. It records the pids it was asked
// for, so that a test can count the look-ups.
type fakeTree struct {
	procs  map[int]fakeProc
	asked  []int
	failOn int // a pid whose look-up fails
}

func (f *fakeTree) Process(_ context.Context, pid int) ([]string, int, error) {
	f.asked = append(f.asked, pid)

	p, ok := f.procs[pid]
	if !ok || pid == f.failOn {
		return nil, 0, errors.New("no such process")
	}

	return p.args, p.parent, nil
}

// hookParent is the pid every fake tree gives to the parent of the hook.
const hookParent = 100

// chain builds a tree in which the hook's parent is the first argument vector,
// its parent the second, and so on.
func chain(ancestors ...[]string) *fakeTree {
	tree := &fakeTree{procs: map[int]fakeProc{}}

	for i, args := range ancestors {
		parent := hookParent + i + 1
		if i == len(ancestors)-1 {
			parent = 0
		}
		tree.procs[hookParent+i] = fakeProc{args: args, parent: parent}
	}

	return tree
}

func env(vars map[string]string) func(string) string {
	return func(name string) string { return vars[name] }
}

// cursorHome returns a state directory that holds the session record of
// conversation "conv-1" with the given is_background_agent.
func cursorHome(t *testing.T, background bool) string {
	t.Helper()

	home := t.TempDir()

	err := WriteCursorSession(t.Context(), home, CursorSession{
		ConversationID: "conv-1", IsBackgroundAgent: background, ComposerMode: "agent",
		StartedAt: time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("WriteCursorSession: %v", err)
	}

	return home
}

type sessionCase struct {
	name       string
	env        map[string]string
	permission string
	record     string // "", "background" or "foreground": the Cursor session record of the conversation
	tree       *fakeTree
	want       Session
}

func interactive() Session { return Session{Mode: ModeInteractive, Source: SourceDefault} }

func unattended(src ModeSource) Session { return Session{Mode: ModeUnattended, Source: src} }

func (c sessionCase) detect(t *testing.T) Session {
	t.Helper()

	in := SessionInputs{Env: env(c.env), PermissionMode: c.permission, Home: t.TempDir(), ParentPID: hookParent}

	if c.record != "" {
		in.Home, in.ConversationID = cursorHome(t, c.record == "background"), "conv-1"
	} else {
		in.Client, in.SessionID = "claude-code", "session-1"
	}

	if c.tree != nil { // a nil *fakeTree in the interface would not be a nil interface
		in.Processes = c.tree
	}

	return DetectSession(t.Context(), in)
}

func runSessionCases(t *testing.T, cases []sessionCase) {
	t.Helper()

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			if got := c.detect(t); got != c.want {
				t.Errorf("DetectSession = %+v, want %+v", got, c.want)
			}
		})
	}
}

func claudePrint() *fakeTree { return chain([]string{"/usr/local/bin/claude", "-p", "fix the test"}) }

func claudeInteractive() *fakeTree { return chain([]string{"zsh"}, []string{"claude"}) }

// TestSessionSignals is the table test of guard-runtime §22 row
// "Session-mode signals" (FR-3.11, SEC-28): each signal alone yields unattended
// with its source, none yields interactive with default, the source is the
// first signal of the table that matched, and no signal downgrades.
func TestSessionSignals(t *testing.T) {
	t.Parallel()

	t.Run("no signal", func(t *testing.T) {
		t.Parallel()
		runSessionCases(t, []sessionCase{
			{name: "empty environment, no payload mode, no record, no tree", want: interactive()},
			{name: "explicit flag other than 1 is ignored: true", env: map[string]string{"SECRUNA_UNATTENDED": "true"}, want: interactive()},
			{name: "explicit flag other than 1 is ignored: 0", env: map[string]string{"SECRUNA_UNATTENDED": "0"}, want: interactive()},
			{name: "explicit flag other than 1 is ignored: 1 with a space", env: map[string]string{"SECRUNA_UNATTENDED": "1 "}, want: interactive()},
			{name: "GITHUB_ACTIONS other than true", env: map[string]string{"GITHUB_ACTIONS": "false"}, want: interactive()},
			{name: "permission mode default", permission: "default", want: interactive()},
			{name: "permission mode acceptEdits", permission: "acceptEdits", want: interactive()},
			{name: "permission mode plan", permission: "plan", want: interactive()},
			{name: "permission mode auto", permission: "auto", want: interactive()},
			{name: "cursor record of a foreground session", record: "foreground", want: interactive()},
			{name: "claude without print", tree: claudeInteractive(), want: interactive()},
			{name: "codex without exec", tree: chain([]string{"codex", "--model", "o-large"}), want: interactive()},
			{name: "codex -p is a profile, not print", tree: chain([]string{"codex", "-p", "work"}), want: interactive()},
			{name: "codex whose first non-option argument is not exec", tree: chain([]string{"codex", "resume", "exec"}), want: interactive()},
			{name: "codex subcommand after an option value", tree: chain([]string{"codex", "-m", "o3", "resume", "exec"}), want: interactive()},
			{name: "-p on a process that is not a client", tree: chain([]string{"grep", "-p", "x"}, []string{"zsh"}), want: interactive()},
			{name: "print run beyond the third ancestor", tree: chain([]string{"sh"}, []string{"sh"}, []string{"sh"}, []string{"claude", "-p"}), want: interactive()},
			{name: "the walk stops at the first client", tree: chain([]string{"claude"}, []string{"claude", "-p"}), want: interactive()},
			{name: "long claude option with a p is not print", tree: chain([]string{"claude", "--plugin-dir", "x", "--permission-mode=plan"}), want: interactive()},
			{name: "claude script under node without print", tree: chain([]string{"node", "/usr/local/bin/claude", "--continue"}), want: interactive()},
			{name: "print before the claude script is an option of node", tree: chain([]string{"node", "-p", "/usr/local/bin/claude"}), want: interactive()},
			{name: "another script under node that names a client", tree: chain([]string{"node", "/src/build.js", "claude", "-p"}), want: interactive()},
			{name: "a script file named agent.js is not a client", tree: chain([]string{"node", "/src/agent.js", "-p", "3000"}), want: interactive()},
			{name: "node without a script", tree: chain([]string{"node"}), want: interactive()},
			{name: "process with an empty argument vector", tree: chain(nil, []string{"sh"}), want: interactive()},
		})
	})

	t.Run("each signal alone", func(t *testing.T) {
		t.Parallel()

		cases := []sessionCase{
			{name: "1 SECRUNA_UNATTENDED=1", env: map[string]string{"SECRUNA_UNATTENDED": "1"}, want: unattended(SourceEnvExplicit)},
			{name: "2 CI=true", env: map[string]string{"CI": "true"}, want: unattended(SourceEnvCI)},
			{name: "2 GITHUB_ACTIONS=true", env: map[string]string{"GITHUB_ACTIONS": "true"}, want: unattended(SourceEnvCI)},
			{name: "3 bypassPermissions", permission: "bypassPermissions", want: unattended(SourceClientPermissionMode)},
			{name: "3 dontAsk", permission: "dontAsk", want: unattended(SourceClientPermissionMode)},
			{name: "4 cursor record of a background agent", record: "background", want: unattended(SourceClientSessionStart)},
			{name: "5 claude -p as parent", tree: claudePrint(), want: unattended(SourceClientProcess)},
			{name: "5 claude --print as grandparent", tree: chain([]string{"sh", "-c", "hook"}, []string{"claude", "--print"}), want: unattended(SourceClientProcess)},
			{name: "5 cursor-agent -p as third ancestor", tree: chain([]string{"sh"}, []string{"node"}, []string{"/opt/cursor/cursor-agent", "-p", "x"}), want: unattended(SourceClientProcess)},
			{name: "5 agent --print", tree: chain([]string{"agent", "--force", "--print"}), want: unattended(SourceClientProcess)},
			{name: "5 codex exec", tree: chain([]string{"codex", "exec", "run the tests"}), want: unattended(SourceClientProcess)},
			{name: "5 codex exec after options", tree: chain([]string{"/usr/bin/codex", "--yolo", "exec"}), want: unattended(SourceClientProcess)},
			{name: "5 codex exec after -m and its value", tree: chain([]string{"codex", "-m", "o3", "exec", "x"}), want: unattended(SourceClientProcess)},
			{name: "5 codex exec after --model and its value", tree: chain([]string{"codex", "--model", "x", "exec"}), want: unattended(SourceClientProcess)},
			{name: "5 codex exec after -c and its value", tree: chain([]string{"codex", "-c", "k=v", "exec"}), want: unattended(SourceClientProcess)},
			{name: "5 codex exec after the profile -p", tree: chain([]string{"codex", "-p", "work", "exec"}), want: unattended(SourceClientProcess)},
			{name: "5 codex exec after --model=value", tree: chain([]string{"codex", "--model=o3", "exec"}), want: unattended(SourceClientProcess)},
			{name: "5 codex exec after two options with values", tree: chain([]string{"codex", "--profile", "work", "--cd", "/src", "exec"}), want: unattended(SourceClientProcess)},
			{name: "5 codex exec after a flag and an option value", tree: chain([]string{"codex", "--yolo", "-m", "o3", "exec"}), want: unattended(SourceClientProcess)},
			{name: "5 claude --print=value", tree: chain([]string{"claude", "--print=true"}), want: unattended(SourceClientProcess)},
			{name: "5 claude -cp, combined short options", tree: chain([]string{"claude", "-cp", "x"}), want: unattended(SourceClientProcess)},
			{name: "5 cursor-agent -pf, combined short options", tree: chain([]string{"cursor-agent", "-pf", "x"}), want: unattended(SourceClientProcess)},
			{name: "5 claude script under node", tree: chain([]string{"/usr/bin/node", "/usr/local/bin/claude", "-p", "x"}), want: unattended(SourceClientProcess)},
			{name: "5 claude script under node with options", tree: chain([]string{"node", "--max-old-space-size=4096", "-r", "./hook.js", "/usr/local/bin/claude", "-p"}), want: unattended(SourceClientProcess)},
			{name: "5 claude package script under node", tree: chain([]string{"node", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js", "--print"}), want: unattended(SourceClientProcess)},
			{name: "5 codex package script under node", tree: chain([]string{"node", "/usr/lib/node_modules/@openai/codex/bin/codex.js", "-m", "o3", "exec"}), want: unattended(SourceClientProcess)},
			{name: "5 claude script under bun", tree: chain([]string{"bun", "/home/alice/.bun/bin/claude", "-p"}), want: unattended(SourceClientProcess)},
			{name: "5 claude -p above another script under node", tree: chain([]string{"node", "/src/build.js", "claude"}, []string{"claude", "-p"}), want: unattended(SourceClientProcess)},
			{name: "5 claude -p as pid 1 (container without init)", tree: &fakeTree{procs: map[int]fakeProc{hookParent: {args: []string{"sh", "-c", "hook"}, parent: 1}, 1: {args: []string{"claude", "-p", "x"}}}}, want: unattended(SourceClientProcess)},
		}

		for _, name := range []string{
			"GITLAB_CI", "BUILDKITE", "JENKINS_URL", "TF_BUILD", "CIRCLECI", "TEAMCITY_VERSION",
			"BITBUCKET_BUILD_NUMBER", "CODEBUILD_BUILD_ID",
		} {
			cases = append(cases, sessionCase{name: "2 " + name, env: map[string]string{name: "x"}, want: unattended(SourceEnvCI)})
		}

		runSessionCases(t, cases)
	})

	t.Run("the source is the first signal that matched", func(t *testing.T) {
		t.Parallel()

		all := map[string]string{"SECRUNA_UNATTENDED": "1", "CI": "true"}
		ci := map[string]string{"CI": "true"}

		runSessionCases(t, []sessionCase{
			{name: "signals 1 to 5", env: all, permission: "dontAsk", record: "background", tree: claudePrint(), want: unattended(SourceEnvExplicit)},
			{name: "signals 2 to 5", env: ci, permission: "dontAsk", record: "background", tree: claudePrint(), want: unattended(SourceEnvCI)},
			{name: "signals 3 to 5", permission: "dontAsk", record: "background", tree: claudePrint(), want: unattended(SourceClientPermissionMode)},
			{name: "signals 4 and 5", record: "background", tree: claudePrint(), want: unattended(SourceClientSessionStart)},
		})
	})

	t.Run("a later interactive-looking signal never downgrades", func(t *testing.T) {
		t.Parallel()

		calm := map[string]string{"SECRUNA_UNATTENDED": "0", "CI": "false", "GITHUB_ACTIONS": "false"}
		with := func(name, value string) map[string]string {
			out := map[string]string{name: value}
			for k, v := range calm {
				if k != name {
					out[k] = v
				}
			}

			return out
		}

		runSessionCases(t, []sessionCase{
			{name: "1 then interactive 2 to 5", env: with("SECRUNA_UNATTENDED", "1"), permission: "default", record: "foreground", tree: claudeInteractive(), want: unattended(SourceEnvExplicit)},
			{name: "2 after SECRUNA_UNATTENDED=0, then interactive 3 to 5", env: with("CI", "true"), permission: "default", record: "foreground", tree: claudeInteractive(), want: unattended(SourceEnvCI)},
			{name: "3 after a calm environment, then interactive 4 and 5", env: calm, permission: "bypassPermissions", record: "foreground", tree: claudeInteractive(), want: unattended(SourceClientPermissionMode)},
			{name: "4 after interactive 1 to 3, then interactive 5", env: calm, permission: "default", record: "background", tree: claudeInteractive(), want: unattended(SourceClientSessionStart)},
			{name: "5 after interactive 1 to 4", env: calm, permission: "default", record: "foreground", tree: claudePrint(), want: unattended(SourceClientProcess)},
		})
	})
}

// TestSessionSignalsCIValues is criterion 2: CI=false, CI=0 and CI= give
// interactive, every other value gives unattended.
func TestSessionSignalsCIValues(t *testing.T) {
	t.Parallel()

	var cases []sessionCase

	for _, value := range []string{"", "0", "false", "FALSE", "False"} {
		cases = append(cases, sessionCase{name: "CI=" + value, env: map[string]string{"CI": value}, want: interactive()})
	}

	for _, value := range []string{"true", "1", "TRUE", "yes", "no", "00", " "} {
		cases = append(cases, sessionCase{name: "CI=" + value, env: map[string]string{"CI": value}, want: unattended(SourceEnvCI)})
	}

	runSessionCases(t, cases)
}

// TestSessionSignalsProcessWalk: signal 5 asks for at most three ancestors,
// parent first, stops at the first client, and distinguishes a failed look-up
// from a completed walk without a client signal.
func TestSessionSignalsProcessWalk(t *testing.T) {
	t.Parallel()

	detect := func(tree *fakeTree) Session {
		return DetectSession(t.Context(), SessionInputs{Client: "claude-code", SessionID: "session-1", Env: env(nil), Home: t.TempDir(), ParentPID: hookParent, Processes: tree})
	}

	deep := chain([]string{"sh"}, []string{"sh"}, []string{"sh"}, []string{"claude", "-p"})
	if got := detect(deep); got != interactive() || !slices.Equal(deep.asked, []int{100, 101, 102}) {
		t.Errorf("deep tree: session %+v, look-ups %v; want interactive and [100 101 102]", got, deep.asked)
	}

	first := chain([]string{"claude", "-p"}, []string{"sh"})
	if got := detect(first); got != unattended(SourceClientProcess) || !slices.Equal(first.asked, []int{100}) {
		t.Errorf("client as parent: session %+v, look-ups %v; want unattended and [100]", got, first.asked)
	}

	failing := chain([]string{"sh"}, []string{"claude", "-p"})
	failing.failOn = 100

	unavailable := Session{ModeInteractive, ModeSource("process_unavailable")}
	if got := detect(failing); got != unavailable || !slices.Equal(failing.asked, []int{100}) {
		t.Errorf("failed look-up: session %+v, look-ups %v; want %+v and [100]", got, failing.asked, unavailable)
	}

	// pid 1 is an ancestor like any other (a client started as pid 1 of a
	// container); the walk stops only below it, at pid 0.
	initClient := &fakeTree{procs: map[int]fakeProc{hookParent: {args: []string{"sh"}, parent: 1}, 1: {args: []string{"claude", "-p"}}}}
	if got := detect(initClient); got != unattended(SourceClientProcess) || !slices.Equal(initClient.asked, []int{100, 1}) {
		t.Errorf("pid 1 is claude -p: session %+v, look-ups %v; want unattended and [100 1]", got, initClient.asked)
	}

	initSystem := &fakeTree{procs: map[int]fakeProc{hookParent: {args: []string{"sh"}, parent: 1}, 1: {args: []string{"/sbin/launchd"}, parent: 0}}}
	if got := detect(initSystem); got != interactive() || !slices.Equal(initSystem.asked, []int{100, 1}) {
		t.Errorf("pid 1 is the init system: session %+v, look-ups %v; want interactive and [100 1] (no look-up of pid 0)", got, initSystem.asked)
	}

	initRefused := &fakeTree{procs: map[int]fakeProc{hookParent: {args: []string{"sh"}, parent: 1}}}
	if got := detect(initRefused); got != unavailable || !slices.Equal(initRefused.asked, []int{100, 1}) {
		t.Errorf("pid 1 not readable: session %+v, look-ups %v; want %+v and [100 1]", got, initRefused.asked, unavailable)
	}

	asParent := &fakeTree{procs: map[int]fakeProc{1: {args: []string{"codex", "exec"}}}}
	parentIsInit := SessionInputs{Client: "codex", SessionID: "session-1", Env: env(nil), Home: t.TempDir(), ParentPID: 1, Processes: asParent}

	if got := DetectSession(t.Context(), parentIsInit); got != unattended(SourceClientProcess) || !slices.Equal(asParent.asked, []int{1}) {
		t.Errorf("hook parent is pid 1 (codex exec): session %+v, look-ups %v; want unattended and [1]", got, asParent.asked)
	}

	// An earlier signal decides without a look-up, and a nil tree (Windows) is signals 1 to 4 only.
	unused := claudePrint()
	in := SessionInputs{Client: "claude-code", SessionID: "session-1", Env: env(map[string]string{"CI": "true"}), Home: t.TempDir(), ParentPID: hookParent, Processes: unused}

	if got := DetectSession(t.Context(), in); got != unattended(SourceEnvCI) || len(unused.asked) != 0 {
		t.Errorf("CI=true: session %+v, look-ups %v; want env_ci and none", got, unused.asked)
	}
}

// TestSessionTestSwitch is criterion 3: a build without the tag testkeys
// (every release build, SEC-7) ignores SECRUNA_TEST_SESSION in both directions;
// a build with the tag obeys it. Run it in both builds:
//
//	tools/go test ./internal/guard/hook -run TestSessionTestSwitch -v
//	tools/go test -tags testkeys ./internal/guard/hook -run TestSessionTestSwitch -v
func TestSessionTestSwitch(t *testing.T) {
	t.Parallel()

	const name = "SECRUNA_TEST_SESSION"

	forcedDown := sessionCase{env: map[string]string{name: "interactive", "CI": "true"}, tree: claudePrint()}.detect(t)
	forcedUp := sessionCase{env: map[string]string{name: "unattended"}}.detect(t)
	unknown := sessionCase{env: map[string]string{name: "sometimes", "CI": "true"}}.detect(t)

	wantDown, wantUp := unattended(SourceEnvCI), interactive()
	if keysets.TestKeys {
		wantDown = Session{ModeInteractive, SourceDefault}
		wantUp = unattended(SourceEnvExplicit)
	}

	if forcedDown != wantDown {
		t.Errorf("testkeys=%v, %s=interactive with CI=true: %+v, want %+v", keysets.TestKeys, name, forcedDown, wantDown)
	}

	if forcedUp != wantUp {
		t.Errorf("testkeys=%v, %s=unattended: %+v, want %+v", keysets.TestKeys, name, forcedUp, wantUp)
	}

	if unknown != unattended(SourceEnvCI) {
		t.Errorf("testkeys=%v, %s=sometimes with CI=true: %+v, want detection as usual", keysets.TestKeys, name, unknown)
	}
}

func TestSessionHomeMustBeAbsolute(t *testing.T) {
	// Isolate even a regressed relative write from the repository.
	t.Chdir(t.TempDir())
	for _, home := range []string{"", "relative"} {
		t.Run("home="+home, func(t *testing.T) {
			if err := WriteCursorSession(t.Context(), home, sampleCursorSession(true)); err == nil || !strings.Contains(err.Error(), "home must be absolute") {
				t.Errorf("write with invalid home: %v; want home must be absolute", err)
			}
			if _, err := os.Stat(filepath.Join(home, "state")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("write touched a relative state directory: %v", err)
			}
			// An absent record under an invalid home is not evidence of foreground mode.
			if !cursorBackgroundAgent(t.Context(), home, "absent") {
				t.Error("invalid record home yielded foreground mode")
			}
			in := SessionInputs{Client: "codex", SessionID: "absent", Home: home, Env: env(nil)}
			if got := DetectSession(t.Context(), in); got.Mode != ModeUnattended {
				t.Errorf("invalid persistence home: %+v; want unattended", got)
			}
		})
	}
}

// The override implementation is exercised in ordinary builds as well as the
// tagged integration build; TestSessionTestSwitch checks the build-time gate.
func TestSessionOverrideBehavior(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		value string
		want  Session
		ok    bool
	}{
		{"interactive", Session{ModeInteractive, SourceDefault}, true},
		{"unattended", unattended(SourceEnvExplicit), true},
		{"", Session{}, false},
		{"sometimes", Session{}, false},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Parallel()
			got, ok := sessionTestOverride(tc.value)
			if got != tc.want || ok != tc.ok {
				t.Errorf("override = %+v, %v; want %+v, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

// TestSessionOverrideSourceInSchemas: a forced session records a mode and a source that the
// event schema (session_mode, session_mode_source) and the action schema (session.mode,
// session.mode_source) accept. A source outside them makes every forced call an internal error
// that logs nothing.
func TestSessionOverrideSourceInSchemas(t *testing.T) {
	t.Parallel()
	enums := map[string][]string{}
	for _, tc := range []struct{ schemaName, mode, source string }{
		{"event-v1", "/properties/session_mode", "/properties/session_mode_source"},
		{"action-v1", "/properties/session/properties/mode", "/properties/session/properties/mode_source"},
	} {
		raw, ok := schema.Source(tc.schemaName)
		if !ok {
			t.Fatalf("schema %s is not embedded", tc.schemaName)
		}
		var doc any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		enums[tc.schemaName+" mode"] = schemaEnum(t, doc, tc.mode)
		enums[tc.schemaName+" source"] = schemaEnum(t, doc, tc.source)
	}
	for _, value := range []string{"interactive", "unattended"} {
		got, ok := sessionTestOverride(value)
		if !ok {
			t.Fatalf("override %q not accepted", value)
		}
		for name, enum := range enums {
			want := string(got.Source)
			if strings.HasSuffix(name, " mode") {
				want = string(got.Mode)
			}
			if !slices.Contains(enum, want) {
				t.Errorf("override %q: %s %q is not in %v", value, name, want, enum)
			}
		}
	}
}

// schemaEnum is the enum of the JSON Schema node at the JSON pointer ptr.
func schemaEnum(t *testing.T, doc any, ptr string) []string {
	t.Helper()
	node := doc
	for _, key := range strings.Split(strings.TrimPrefix(ptr, "/"), "/") {
		m, ok := node.(map[string]any)
		if !ok {
			t.Fatalf("%s: no object at %q", ptr, key)
		}
		node = m[key]
	}
	m, _ := node.(map[string]any)
	values, _ := m["enum"].([]any)
	if len(values) == 0 {
		t.Fatalf("%s: no enum", ptr)
	}
	out := make([]string, 0, len(values))
	for _, v := range values {
		s, _ := v.(string)
		out = append(out, s)
	}
	return out
}

// TestSessionMarkerOfRetiredSource: a marker that holds a source the schemas do not know (such
// as the retired test_override) stays unattended and reads back with a schema-valid source.
func TestSessionMarkerOfRetiredSource(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	path := filepath.Join(home, "state", "sessions", "unattended-"+conversationDigest("claude-code\x00session-1"))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("test_override"), 0o600); err != nil {
		t.Fatal(err)
	}
	in := SessionInputs{Client: "claude-code", SessionID: "session-1", Env: env(nil), Home: home}
	if got, want := DetectSession(t.Context(), in), unattended(SourceClientSessionStart); got != want {
		t.Errorf("marker test_override: %+v; want %+v", got, want)
	}
}

func TestSessionClientNamespaces(t *testing.T) {
	t.Parallel()
	for _, first := range []string{"claude-code", "codex", "cursor"} {
		t.Run(first, func(t *testing.T) {
			t.Parallel()
			in := SessionInputs{Client: first, SessionID: "session-1", Home: t.TempDir(), Env: env(map[string]string{"CI": "true"})}
			if got := DetectSession(t.Context(), in); got != unattended(SourceEnvCI) {
				t.Fatalf("initial session = %+v, want unattended", got)
			}
			in.Env = env(nil)
			for _, client := range []string{"claude-code", "codex", "cursor"} {
				in.Client = client
				want := interactive()
				if client == first {
					want = unattended(SourceEnvCI)
				}
				if got := DetectSession(t.Context(), in); got != want {
					t.Errorf("same session id under %s = %+v, want %+v", client, got, want)
				}
			}
		})
	}
}

func TestSessionPersistsAcrossCalls(t *testing.T) {
	t.Parallel()
	for _, client := range []string{"claude-code", "codex", "cursor"} {
		t.Run(client, func(t *testing.T) {
			t.Parallel()
			in := SessionInputs{Client: client, SessionID: "session-1", Home: t.TempDir(), Env: env(nil), PermissionMode: "bypassPermissions"}
			want := unattended(SourceClientPermissionMode)
			if got := DetectSession(t.Context(), in); got != want {
				t.Fatalf("first call = %+v, want %+v", got, want)
			}
			in.PermissionMode = "default"
			if got := DetectSession(t.Context(), in); got != want {
				t.Errorf("later call = %+v, want persisted %+v", got, want)
			}
			in.SessionID = "session-2"
			if got := DetectSession(t.Context(), in); got != interactive() {
				t.Errorf("separate session = %+v, want interactive", got)
			}
		})
	}
}

// TestSessionMarkerVanishedFailsClosed covers the exclusive-create race: the
// marker existed when the create failed and is gone when it is read. The
// result is the closed session, never an empty mode or source.
func TestSessionMarkerVanishedFailsClosed(t *testing.T) {
	t.Parallel()
	want := unattended(SourceClientSessionStart)
	if got := existingMarker(t.TempDir(), "unattended-absent"); got != want {
		t.Fatalf("vanished marker = %+v, want %+v", got, want)
	}
	if got := existingMarker(filepath.Join(t.TempDir(), "absent"), "unattended-absent"); got != want {
		t.Fatalf("vanished directory = %+v, want %+v", got, want)
	}
}

// TestSessionMarkerSymlinkNotFollowed shows that the marker is read inside the
// sessions directory only: a marker replaced by a link to a file elsewhere is
// unreadable, which keeps the session unattended with the closed source.
func TestSessionMarkerSymlinkNotFollowed(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	in := SessionInputs{Client: "claude-code", SessionID: "session-1", Home: home, Env: env(nil)}
	dir := filepath.Join(home, "state", "sessions")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "marker")
	if err := os.WriteFile(outside, []byte(SourceEnvCI), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "unattended-"+conversationDigest("claude-code\x00session-1"))); err != nil {
		t.Fatal(err)
	}
	if got, want := DetectSession(t.Context(), in), unattended(SourceClientSessionStart); got != want {
		t.Fatalf("linked marker = %+v, want %+v", got, want)
	}
}

// TestSessionMarkerIncomplete covers a process or a disk that stopped between creating the
// marker and writing its source: whatever part of the content is there, the session stays
// unattended for later calls without a signal.
func TestSessionMarkerIncomplete(t *testing.T) {
	t.Parallel()
	for _, content := range []string{"", "env", "client_", "env_ci\n"} {
		t.Run(fmt.Sprintf("%q", content), func(t *testing.T) {
			t.Parallel()
			in := SessionInputs{Client: "codex", SessionID: "session-1", Home: t.TempDir(), Env: env(nil)}
			dir := filepath.Join(in.Home, "state", "sessions")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "unattended-"+conversationDigest("codex\x00session-1")), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if got, want := DetectSession(t.Context(), in), unattended(SourceClientSessionStart); got != want {
				t.Errorf("DetectSession = %+v, want %+v", got, want)
			}
		})
	}
}

// TestSessionMarkerDoesNotExpire pins the lifetime of the marker: its age is not read, because a
// client can resume a session under its old id long after the unattended run.
func TestSessionMarkerDoesNotExpire(t *testing.T) {
	t.Parallel()
	in := SessionInputs{Client: "claude-code", SessionID: "session-1", Home: t.TempDir(), Env: env(map[string]string{"CI": "true"})}
	first := DetectSession(t.Context(), in)
	marker := filepath.Join(in.Home, "state", "sessions", "unattended-"+conversationDigest("claude-code\x00session-1"))
	old := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(marker, old, old); err != nil {
		t.Fatal(err)
	}
	in.Env = env(nil)
	if got := DetectSession(t.Context(), in); first != unattended(SourceEnvCI) || got != first {
		t.Errorf("first call %+v, resumed call %+v; want %+v twice", first, got, unattended(SourceEnvCI))
	}
}

// TestSessionMarkerDeletionBlocked checks the hook's built-in policy for an agent tool
// call targeting the marker. It does not claim to stop deletion outside the hook.
func TestSessionMarkerDeletionBlocked(t *testing.T) {
	f := reuseCaseInstall(t, "enforce")
	in := SessionInputs{Client: "claude-code", SessionID: "acme-session", Home: f.home, Env: env(map[string]string{"CI": "true"})}
	if got := DetectSession(t.Context(), in); got != unattended(SourceEnvCI) {
		t.Fatalf("initial session = %+v, want unattended", got)
	}
	marker := filepath.Join(f.home, "state", "sessions", "unattended-"+conversationDigest("claude-code\x00acme-session"))
	denyReason(t, f.run("", f.payload(fmt.Sprintf("rm %q", marker))))
	recs := f.records("guard.decision")
	if len(recs) != 1 || recs[0]["decision"] != "blocked" || recs[0]["rule_id"] != "builtin/guard-files-write" {
		t.Fatalf("marker deletion did not produce the built-in blocked decision: %v", recs)
	}
	in.Env = env(nil)
	if got := DetectSession(t.Context(), in); got != unattended(SourceEnvCI) {
		t.Fatalf("later session = %+v, want the persisted unattended signal", got)
	}
}

// TestSessionMarkerConcurrentWriters runs the first calls of one session at once, each with its
// own signal. Every call is unattended, also one that reads the marker while another writes it,
// and exactly one of the signals is latched for the later calls.
func TestSessionMarkerConcurrentWriters(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	signals := []SessionInputs{
		{Env: env(map[string]string{"SECRUNA_UNATTENDED": "1"})},
		{Env: env(map[string]string{"CI": "true"})},
		{Env: env(nil), PermissionMode: "bypassPermissions"},
	}
	got := make([]Session, 24)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range got {
		in := signals[i%len(signals)]
		in.Client, in.SessionID, in.Home = "claude-code", "session-1", home
		wg.Go(func() {
			<-start
			got[i] = DetectSession(t.Context(), in)
		})
	}
	close(start)
	wg.Wait()
	for i, s := range got {
		if s.Mode != ModeUnattended {
			t.Errorf("call %d = %+v, want unattended", i, s)
		}
	}
	later := DetectSession(t.Context(), SessionInputs{Client: "claude-code", SessionID: "session-1", Home: home, Env: env(nil)})
	if later.Mode != ModeUnattended || !slices.Contains([]ModeSource{SourceEnvExplicit, SourceEnvCI, SourceClientPermissionMode}, later.Source) {
		t.Errorf("later call = %+v, want one of the signals latched", later)
	}
}

// TestParseProcStatParent covers the /proc/<pid>/stat reader of the Linux
// process tree; the parser lives in session.go so that it is tested on every
// platform.
func TestParseProcStatParent(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		stat string
		want int
		ok   bool
	}{
		"plain":                  {"4242 (claude) S 4100 4242 4100 34816 4242 4194304 1 0\n", 4100, true},
		"space in the name":      {"7 (tmux: server) S 1 7 7 0 -1 4194560\n", 1, true},
		"parenthesis in name":    {"9 (a) R 5 (b) S 77 9 9\n", 77, true},
		"kernel thread parent 0": {"2 (kthreadd) S 0 0 0 0 -1\n", 0, true},
		"empty":                  {"", 0, false},
		"no parenthesis":         {"4242 claude S 4100\n", 0, false},
		"ends after the state":   {"4242 (claude) S", 0, false},
		"parent not a number":    {"4242 (claude) S abc 1\n", 0, false},
		"negative parent":        {"4242 (claude) S -5 1\n", 0, false},
	} {
		got, err := parseProcStatParent([]byte(c.stat))
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("%s: parseProcStatParent(%q) = %d, %v; want %d, ok=%v", name, c.stat, got, err, c.want, c.ok)
		}
	}
}

// TestSplitArgs covers the NUL-separated argument vector of /proc/<pid>/cmdline.
func TestSplitArgs(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		raw  string
		want []string
	}{
		"empty (kernel thread)":   {"", nil},
		"one argument":            {"claude\x00", []string{"claude"}},
		"print run":               {"claude\x00-p\x00fix it\x00", []string{"claude", "-p", "fix it"}},
		"empty argument is kept":  {"claude\x00\x00-p\x00", []string{"claude", "", "-p"}},
		"no terminating NUL":      {"codex\x00exec", []string{"codex", "exec"}},
		"rewritten title, spaces": {"claude -p\x00", []string{"claude -p"}},
	} {
		if got := splitArgs([]byte(c.raw)); !slices.Equal(got, c.want) {
			t.Errorf("%s: splitArgs(%q) = %q, want %q", name, c.raw, got, c.want)
		}
	}
}

// procArgs2 builds a kern.procargs2 buffer as the kernel lays it out: argc, the
// executable path, NUL padding to the next multiple of eight bytes counted from
// the path, the arguments, then the environment.
func procArgs2(argc uint32, path string, args, environ []string) []byte {
	buf := binary.LittleEndian.AppendUint32(nil, argc)
	buf = append(buf, path...)
	buf = append(buf, make([]byte, 8-len(path)%8)...)

	for _, s := range slices.Concat(args, environ) {
		buf = append(append(buf, s...), 0)
	}

	return buf
}

// TestParseProcArgs2 covers the kern.procargs2 reader of the macOS process
// tree; the parser lives in session.go so that it is tested on every platform.
// Exactly argc strings after the padded executable path are the argument
// vector, an empty argument is kept even as argv[0], the environment behind
// them is never returned, and a buffer that does not hold argc strings is
// refused.
func TestParseProcArgs2(t *testing.T) {
	t.Parallel()

	environ := []string{"HOME=/home/alice", "-p", "--print", "exec"}
	badPadding := procArgs2(1, "/bin/zsh", []string{"-zsh"}, nil)
	badPadding[4+len("/bin/zsh")+3] = 'x'

	for name, c := range map[string]struct {
		buf  []byte
		want []string
		ok   bool
	}{
		"print run":                   {procArgs2(3, "/opt/bin/claude", []string{"claude", "-p", "fix it"}, environ), []string{"claude", "-p", "fix it"}, true},
		"path of seven, one NUL":      {procArgs2(1, "/bin/sh", []string{"-sh"}, environ), []string{"-sh"}, true},
		"path of eight, eight NULs":   {procArgs2(1, "/bin/zsh", []string{"-zsh"}, environ), []string{"-zsh"}, true},
		"empty argument kept":         {procArgs2(3, "/x/codex", []string{"codex", "", "exec"}, nil), []string{"codex", "", "exec"}, true},
		"empty argv[0] kept":          {procArgs2(2, "/opt/bin/claude", []string{"", "-p"}, environ), []string{"", "-p"}, true},
		"leading empty arguments":     {procArgs2(3, "/bin/zsh", []string{"", "", "x"}, environ), []string{"", "", "x"}, true},
		"environment not args":        {procArgs2(1, "/opt/bin/claude", []string{"claude"}, environ), []string{"claude"}, true},
		"padding holds a character":   {badPadding, nil, false},
		"padding cut short":           {procArgs2(1, "/bin/x", nil, nil)[:4+len("/bin/x")+1], nil, false},
		"empty buffer":                {nil, nil, false},
		"argc only":                   {procArgs2(1, "", nil, nil)[:4], nil, false},
		"argc zero":                   {procArgs2(0, "/bin/x", nil, environ), nil, false},
		"argc beyond the data":        {procArgs2(9, "/bin/x", []string{"x", "-p"}, nil), nil, false},
		"argc enormous":               {procArgs2(1<<31, "/bin/x", []string{"x"}, nil), nil, false},
		"path not terminated":         {binary.LittleEndian.AppendUint32(nil, 1), nil, false},
		"last argument unterminated":  {[]byte(strings.TrimSuffix(string(procArgs2(2, "/bin/x", []string{"x", "-p"}, nil)), "\x00")), nil, false},
		"argv[0] empty, rest missing": {procArgs2(2, "/bin/zsh", []string{""}, nil), nil, false},
	} {
		got, err := parseProcArgs2(c.buf)
		if (err == nil) != c.ok || !slices.Equal(got, c.want) {
			t.Errorf("%s: parseProcArgs2 = %q, %v; want %q, ok=%v", name, got, err, c.want, c.ok)
		}
	}
}

// FuzzParseProcArgs2: the parser never panics, and what it returns is as many
// strings as the buffer announces, each of them present in the buffer.
func FuzzParseProcArgs2(f *testing.F) {
	f.Add(procArgs2(3, "/opt/bin/claude", []string{"claude", "-p", "fix it"}, []string{"A=b"}))
	f.Add(procArgs2(2, "/bin/zsh", []string{"", "-p"}, []string{"A=b"}))
	f.Add(procArgs2(9, "/bin/x", []string{"x"}, nil))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, buf []byte) {
		args, err := parseProcArgs2(buf)
		if err != nil {
			if args != nil {
				t.Fatalf("parseProcArgs2 refused the buffer but returned %q", args)
			}

			return
		}

		if argc := binary.LittleEndian.Uint32(buf); uint32(len(args)) != argc { //nolint:gosec // G115: a length is not negative.
			t.Fatalf("parseProcArgs2 returned %d arguments for argc %d", len(args), argc)
		}

		for _, a := range args {
			if !strings.Contains(string(buf[4:]), a+"\x00") {
				t.Fatalf("argument %q is not a string of the buffer", a)
			}
		}
	})
}
