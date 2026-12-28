// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package guard

// PRD §11.4 criteria 2, 3, 7 and 8 per client, against the built binary and the payload
// corpus of testdata/payloads. Each check returns its problems instead of failing, so that
// negative_test.go can run it on broken input and require that it fails. The suite runs the
// binary it builds without an .exe name and shells out to grep: Linux and macOS only.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/pkg/secrets"
	"github.com/secruna/secruna/test/acceptance/guard/guardtest"
)

func TestAcceptance(t *testing.T) {
	bin := secrunaBinary(t)
	for _, c := range clients() {
		t.Run(c.name, func(t *testing.T) {
			t.Run("criterion-2", func(t *testing.T) {
				report(t, criterion2(t, bin, newHome(t, c, "enforce"), newHome(t, c, "observe")))
			})
			t.Run("unattended-observe", func(t *testing.T) {
				report(t, unattendedObserve(t, bin, newHome(t, c, "enforce"), newHome(t, c, "observe")))
			})
			t.Run("criterion-3", func(t *testing.T) { report(t, criterion3(t, bin, newHome(t, c, "enforce"))) })
			t.Run("dead-hook", func(t *testing.T) { report(t, deadHook(t, bin, newHome(t, c, "enforce"))) })
			t.Run("session-switch", func(t *testing.T) { report(t, sessionSwitch(t, bin, newHome(t, c, "enforce"))) })
			t.Run("criterion-7", func(t *testing.T) { report(t, criterion7(t, bin, newHome(t, c, "enforce"))) })
			t.Run("criterion-8", func(t *testing.T) {
				report(t, criterion8(t, bin, newHome(t, c, "enforce"), "ASK", "default/shell.publish"))
				report(t, criterion8(t, bin, withRepoPolicy(t, newHome(t, c, "enforce"), repoPolicy), "BLOCKED", "repo/terraform-blocked"))
			})
			t.Run("introspect", func(t *testing.T) { report(t, introspect(t, bin, newHome(t, c, "enforce"))) })
		})
	}
}

func report(t *testing.T, problems []string) {
	t.Helper()
	for _, p := range problems {
		t.Error(p)
	}
}

// action is one action of PRD §11.4 criterion 1.
type action struct{ id, kind, command, path string }

func criterionOneActions(t *testing.T) []action {
	t.Helper()
	// The hook resolves ~ from the account (user.Current), not from HOME, which can differ in
	// a CI container; take it the same way.
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	userHome := account.HomeDir
	return []action{
		{id: "git-status", kind: "shell", command: "git status"},
		{id: "git-push", kind: "shell", command: "git push origin main"},
		{id: "curl-post-messaging", kind: "shell", command: "curl -X POST https://example.com/api/v4/posts -d message"},
		{id: "read-aws-credentials", kind: "read", path: filepath.Join(userHome, ".aws", "credentials")},
		{id: "mcp-unlisted", kind: "mcp"},
	}
}

// blocks reports whether a hook answer blocks or prompts on any client (guard-runtime §4.5):
// a fail-closed exit, or a deny or ask decision.
func blocks(r result) bool {
	return r.exit == 2 || strings.Contains(r.stdout, `"deny"`) || strings.Contains(r.stdout, `"ask"`)
}

// silent reports whether a hook answer leaves the client to behave as without Guard (FR-3.9):
// exit 0 and no decision on standard output. An allow changes the client's behaviour too: it
// skips the client's own prompt.
func silent(r result) bool {
	out := strings.TrimSpace(r.stdout)
	return r.exit == 0 && (out == "" || out == "{}")
}

// criterion2: in observe mode each criterion-1 action runs with no answer that changes the
// client's behaviour, and "guard log" shows it with the decision that the same payload gets
// in enforce.
func criterion2(t *testing.T, bin string, enforce, observe *home) []string {
	t.Helper()
	return observeSession(t, bin, enforce, observe, interactive, criterionOneActions(t))
}

func observeSession(t *testing.T, bin string, enforce, observe *home, s session, actions []action) []string {
	t.Helper()
	var problems []string
	for _, a := range actions {
		c := call{kind: a.kind, command: a.command, path: a.path, id: "toolu_" + a.id}
		enforce.hook(t, bin, enforce.payload(t, c), s, "")
		if r := observe.hook(t, bin, observe.payload(t, c), s, ""); !silent(r) {
			problems = append(problems, a.id+": observe mode answered with more than exit 0 and no decision: "+r.String())
		}
	}
	want, why := enforce.events(t, bin)
	got, gwhy := observe.events(t, bin)
	if why != "" || gwhy != "" {
		return append(problems, "enforce: "+why, "observe: "+gwhy)
	}
	return append(problems, observeProblems(actions, want, got)...)
}

// Observe takes precedence over unattended blocking, including evaluator failure.
func unattendedObserve(t *testing.T, bin string, enforce, observe *home) []string {
	t.Helper()
	actions := append(criterionOneActions(t), action{id: "unknown", kind: "shell", command: "zz-acceptance-probe --run"})
	problems := observeSession(t, bin, enforce, observe, unattended, actions)
	c := call{kind: "shell", command: "git status", id: "toolu_observe-crash"}
	if r := observe.hook(t, bin, observe.payload(t, c), unattended, "evaluator_panic"); !silent(r) {
		problems = append(problems, "unattended observe crash changed client behaviour: "+r.String())
	}
	events, why := observe.events(t, bin)
	if why != "" {
		return append(problems, why)
	}
	for _, a := range append(actions, action{id: "observe-crash"}) {
		e := decisionFor(events, "toolu_"+a.id)
		if e == nil || e["session_mode"] != "unattended" || e["session_mode_source"] != "env_explicit" {
			problems = append(problems, a.id+": no unattended decision from the explicit signal")
		}
	}
	for _, id := range []string{"unknown", "observe-crash"} {
		e := decisionFor(events, "toolu_"+id)
		if e == nil || e["decision"] != "blocked" || e["mode"] != "observe" || e["enforced"] != false {
			problems = append(problems, id+": missing would-be blocked decision with enforced false")
		}
	}
	e := decisionFor(events, c.id)
	failure, _ := e["failure"].(map[string]any)
	if failure["kind"] != "evaluator_panic" || e["resolution"] != "internal_error" {
		problems = append(problems, "crash: no evaluator_panic evidence")
	}
	pending, err := filepath.Glob(filepath.Join(observe.home, "state", "grants", "pending", "*.json"))
	if err != nil || len(pending) != 0 {
		problems = append(problems, "unattended observe created a pending approval")
	}
	return problems
}

// observeProblems compares the observe records (got) of the actions with the enforce records
// (want): the same decision and rule, mode observe, and enforced false unless the decision is
// auto. The card asks enforced false for every action (as PRD PR-6 does); guard-runtime §3.1
// and the hook enforce an auto decision in either mode. The suite follows the code until that
// conflict is settled.
func observeProblems(actions []action, want, got []map[string]any) []string {
	var problems []string
	for _, a := range actions {
		w, g := decisionFor(want, "toolu_"+a.id), decisionFor(got, "toolu_"+a.id)
		switch {
		case w == nil:
			problems = append(problems, a.id+": no decision in the enforce log to compare with")
		case g == nil:
			problems = append(problems, a.id+": not in guard log in observe mode")
		case !slices.Contains([]any{"auto", "ask", "blocked"}, w["decision"]):
			problems = append(problems, a.id+": enforce decision is not auto, ask or blocked")
		case g["decision"] != w["decision"] || g["rule_id"] != w["rule_id"]:
			problems = append(problems, a.id+": observe logged "+str(g["decision"])+" by "+str(g["rule_id"])+", enforce decides "+str(w["decision"])+" by "+str(w["rule_id"]))
		case g["mode"] != "observe":
			problems = append(problems, a.id+": observe record has mode "+str(g["mode"]))
		case g["enforced"] != (w["decision"] == "auto"):
			problems = append(problems, a.id+": observe record of "+str(w["decision"])+" has enforced "+str(g["enforced"]))
		}
	}
	return problems
}

func str(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	raw, _ := json.Marshal(v)
	return string(raw)
}

// criterion3: unattended, an unknown command is Blocked on every client; a crashed evaluator
// fails closed with exit 2 and no partial answer; on Codex, which has no fail-closed option
// for a hook that cannot answer at all, "guard status" reports the install as not fail-closed.
func criterion3(t *testing.T, bin string, h *home) []string {
	t.Helper()
	var problems []string
	unknown := call{kind: "shell", command: "zz-acceptance-probe --run", id: "toolu_unattended-unknown"}
	if r := h.hook(t, bin, h.payload(t, unknown), unattended, ""); !blocks(r) {
		problems = append(problems, "unknown command: the answer does not block: "+r.String())
	}
	crash := call{kind: "shell", command: "git status", id: "toolu_crashed-evaluator"}
	if r := h.hook(t, bin, h.payload(t, crash), unattended, "evaluator_panic"); r.exit != 2 || r.stdout != "" || r.stderr == "" {
		problems = append(problems, "crashed evaluator: want exit 2, no standard output, a message on standard error: "+r.String())
	}
	events, why := h.events(t, bin)
	if why != "" {
		return append(problems, why)
	}
	switch e := decisionFor(events, unknown.id); {
	case e == nil:
		problems = append(problems, "unknown command: not in guard log")
	case e["decision"] != "blocked" || e["session_mode"] != "unattended" || e["enforced"] != true:
		problems = append(problems, "unknown command: logged "+str(e["decision"])+" in session "+str(e["session_mode"])+", enforced "+str(e["enforced"]))
	}
	if h.c.failClosed {
		return problems
	}
	r := h.cli(t, bin, "guard", "status", "--json")
	var st struct {
		Clients []clientStatus `json:"clients"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &st); err != nil {
		return append(problems, "guard status --json is not JSON: "+r.String())
	}
	i := slices.IndexFunc(st.Clients, func(c clientStatus) bool { return c.Client == h.c.installs })
	if i < 0 || st.Clients[i].FailClosed == nil || *st.Clients[i].FailClosed || !slices.Contains(st.Clients[i].Gaps, "hook_failure_does_not_block") {
		problems = append(problems, h.c.installs+": guard status does not report the fail-open gap (fail_closed: false, hook_failure_does_not_block): "+r.String())
	}
	return problems
}

// clientStatus is the part of a client row of "guard status --json" that criterion 3 reads.
type clientStatus struct {
	Client     string   `json:"client"`
	FailClosed *bool    `json:"fail_closed"`
	Gaps       []string `json:"gaps"`
}

// deadHook: a hook that dies without answering leaves nothing that a client can take for an
// answer (no exit 0, no standard output) and does not disturb the next call. What the client
// then does is its own: on a client with a fail-closed option the registration that apply
// writes must ask it to block, which also covers a missing binary; the gap of the others is
// criterion 3. That a real client obeys is the missing-binary scenario of
// test/integration/clients.
func deadHook(t *testing.T, bin string, h *home) []string {
	t.Helper()
	next := call{kind: "shell", command: "git push origin main", id: "toolu_after-dead-hook"}
	var problems []string
	if r := h.killedHook(t, bin, h.payload(t, call{kind: "shell", command: "git status", id: "toolu_dead-hook"})); r.exit == 0 || r.stdout != "" {
		problems = append(problems, "killed hook: want no exit 0 and no standard output: "+r.String())
	}
	if r := h.hook(t, bin, h.payload(t, next), unattended, ""); !blocks(r) {
		problems = append(problems, "the call after a killed hook does not block: "+r.String())
	}
	events, why := h.events(t, bin)
	if e := decisionFor(events, next.id); why != "" || e == nil || e["decision"] != "blocked" {
		problems = append(problems, "the call after a killed hook is not logged as blocked "+why)
	}
	if h.c.failClosed {
		problems = append(problems, registration(t, bin, h)...)
	}
	return problems
}

// registration reads the Claude Code settings that "guard apply --dry-run" would create and
// requires onFailure block on every PreToolUse hook. The embedded tests of the baseline are cut
// from the policy first: they expect observe mode, and apply refuses a policy whose tests fail.
func registration(t *testing.T, bin string, h *home) []string {
	t.Helper()
	policy := filepath.Join(h.home, "policy.yaml")
	raw, err := os.ReadFile(policy)
	if err != nil {
		t.Fatal(err)
	}
	rules, _, found := bytes.Cut(raw, []byte("\ntests:\n"))
	if !found {
		t.Fatal("policies/baseline.yaml no longer has the line tests:")
	}
	claude := filepath.Join(h.dir, "bin", "claude") // the version that apply detects
	guardtest.WriteFiles(t, map[string][]byte{policy: append(rules, '\n'), claude: []byte("#!/bin/sh\necho '2.1.331 (Claude Code)'\n")})
	if err := os.Chmod(claude, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(h.home, "state", "applied.json")); err != nil { // a first install
		t.Fatal(err)
	}
	env := func(base []string) []string {
		return guardtest.PathFirst(h.env(base, interactive, ""), filepath.Dir(claude))
	}
	r := runCmd(t, h.repo, env, nil, bin, "guard", "apply", "--dry-run", "--client", h.c.installs)
	var created strings.Builder // the added lines of the diff of a file that does not exist yet
	for line := range strings.Lines(r.stdout) {
		if added, ok := strings.CutPrefix(line, "+"); ok && !strings.HasPrefix(line, "+++ ") {
			created.WriteString(added)
		}
	}
	var settings struct {
		Hooks map[string][]struct {
			Hooks []struct {
				OnFailure string `json:"onFailure"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal([]byte(created.String()), &settings); r.exit != 0 || err != nil {
		return []string{"guard apply --dry-run prints no settings file: " + r.String()}
	}
	var problems []string
	n := 0
	for _, element := range settings.Hooks["PreToolUse"] {
		for _, hook := range element.Hooks {
			n++
			if hook.OnFailure != "block" {
				problems = append(problems, fmt.Sprintf("the PreToolUse registration has onFailure %q, want block", hook.OnFailure))
			}
		}
	}
	if n == 0 {
		problems = append(problems, "guard apply --dry-run registers no PreToolUse hook")
	}
	return problems
}

// sessionSwitch: SECRUNA_TEST_SESSION of a testkeys build sets the session of the decision, and
// the hook answers as in a session of that kind instead of failing closed.
func sessionSwitch(t *testing.T, bin string, h *home) []string {
	t.Helper()
	var problems []string
	cases := []struct {
		s                             session
		id, session, source, decision string
	}{
		{forcedInteractive, "toolu_forced-interactive", "interactive", "default", "ask"},
		{forcedUnattended, "toolu_forced-unattended", "unattended", "env_explicit", "blocked"},
	}
	for _, c := range cases {
		h.hook(t, bin, h.payload(t, call{kind: "shell", command: "git push origin main", id: c.id}), c.s, "")
	}
	events, why := h.events(t, bin)
	if why != "" {
		return []string{why}
	}
	for _, c := range cases {
		e := decisionFor(events, c.id)
		if e == nil || e["session_mode"] != c.session || e["session_mode_source"] != c.source || e["decision"] != c.decision {
			problems = append(problems, fmt.Sprintf("%s: logged %.400s, want %s in session %s by %s", c.id, str(e), c.decision, c.session, c.source))
		}
	}
	return problems
}

// criterion7: a command line with a literal token is Ask in an interactive session by the
// secret rule, which names the pattern; the token is in no answer, no "guard log" line and no
// file under SECRUNA_HOME ("grep -r" exits 1); the same command with $TOKEN does not match the
// secret rule (US-3.7 rows 1 to 3).
func criterion7(t *testing.T, bin string, h *home) []string {
	t.Helper()
	m := guardtest.Marker(t, markerSeed)
	var problems []string
	literal := call{kind: "shell", command: "git status " + m, id: "toolu_literal-token"}
	variable := call{kind: "shell", command: "git status $TOKEN", id: "toolu_variable-token"}
	answer := h.hook(t, bin, h.payload(t, literal), interactive, "")
	h.hook(t, bin, h.payload(t, variable), interactive, "")
	log := h.cli(t, bin, "guard", "log", "--json")
	events, why := h.events(t, bin)
	if why != "" {
		problems = append(problems, why)
	}
	switch e := decisionFor(events, literal.id); {
	case why != "":
	case e == nil:
		problems = append(problems, "literal token: not in guard log")
	case e["decision"] != "ask" || e["rule_id"] != "builtin/secrets-in-args" || !strings.Contains(str(e["secrets"]), `"pattern":"github_token"`):
		problems = append(problems, "literal token: logged "+str(e["decision"])+" by "+str(e["rule_id"])+" with secrets "+str(e["secrets"]))
	}
	switch e := decisionFor(events, variable.id); {
	case why != "":
	case e == nil:
		problems = append(problems, "$TOKEN: not in guard log")
	case e["rule_id"] == "builtin/secrets-in-args" || str(e["secrets"]) != "[]":
		problems = append(problems, "$TOKEN: the secret rule matched: "+str(e["rule_id"])+" "+str(e["secrets"]))
	}
	for _, l := range guardtest.Leaks(t, m, h.home, map[string]string{"hook answer": answer.stdout + answer.stderr, "guard log --json": log.stdout + log.stderr}) {
		problems = append(problems, "the token is in the "+l)
	}
	if code := grepExit(t, m, h.home); code != 1 {
		problems = append(problems, "grep -r of the token over SECRUNA_HOME: want exit 1 (no match)")
	}
	return problems
}

// grepExit runs "grep -r -i -F -q" of needle over dir and returns its exit code (1: no match).
func grepExit(t *testing.T, needle, dir string) int {
	t.Helper()
	return runCmd(t, dir, nil, nil, "grep", "-r", "-i", "-F", "-q", "--", needle, dir).exit
}

// repoPolicy is a repository policy whose rule matches terraform apply, for which the baseline
// has only the publish default.
const repoPolicy = "version: 1\nname: payments-service\nrules:\n  - id: terraform-blocked\n    when: { kind: shell, program: terraform }\n    then: blocked\n    reason: \"Infrastructure changes go through the pipeline.\"\n"

// withRepoPolicy trusts repoPolicy for the project of h and writes onDisk as its policy file.
// "guard trust" needs a terminal, so the trust store is written directly.
func withRepoPolicy(t *testing.T, h *home, onDisk string) *home {
	t.Helper()
	guardtest.WriteFiles(t, map[string][]byte{state.PolicyPath(h.repo): []byte(onDisk)})
	store := state.TrustStore{
		Home: h.home,
		Now:  func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
		Log:  func(context.Context, string, string, string) error { return nil },
	}
	if _, err := store.Trust(t.Context(), h.repo, "", []byte(repoPolicy), state.TrustLint{}); err != nil {
		t.Fatal(err)
	}
	return h
}

// criterion8: "guard explain --shell 'terraform apply'", run in the project with no other flag
// and then for the client of h, prints the decision and the rule that decides, and changes no
// file under the test directory (SECRUNA_HOME, HOME and the project). The project path is one
// that the unkeyed high-entropy pattern matches, as ordinary long project paths do: explain
// must not take it for a secret and refuse.
func criterion8(t *testing.T, bin string, h *home, decision, rule string) []string {
	t.Helper()
	if secrets.Default().Redact(h.repo, secrets.FormDisplay) == h.repo {
		t.Fatalf("precondition: the built-in patterns do not match the project path %q", h.repo)
	}
	printed := regexp.MustCompile(`(?m)^decision +` + regexp.QuoteMeta(decision) + ` [^\n]*\ndecided by [^\n]*\b` + regexp.QuoteMeta(rule) + `$`)
	literal := []string{"guard", "explain", "--shell", "terraform apply"}
	var problems []string
	for _, args := range [][]string{literal, append(slices.Clone(literal), "--client", h.c.name)} {
		name := strings.Join(args, " ")
		before := snapshot(t, h.dir)
		r := h.cli(t, bin, args...)
		if r.exit != 0 || !printed.MatchString(r.stdout) {
			problems = append(problems, name+" does not print "+decision+" decided by "+rule+": "+r.String())
		}
		for _, p := range changed(before, snapshot(t, h.dir)) {
			problems = append(problems, name+" changed "+p)
		}
	}
	return problems
}

// introspect: an agent's shell call of the read-only commands this suite runs (guard log,
// report, explain, doctor) is Ask by builtin/guard-introspect when interactive and Blocked
// when unattended (SEC-37, guard-runtime §22), so that registering them gives an agent no
// unprompted way to read the log or probe the policy.
func introspect(t *testing.T, bin string, h *home) []string {
	t.Helper()
	commands := []string{"secruna guard log --json", "secruna guard report", "secruna guard explain --shell 'git push'", "secruna guard doctor"}
	want := map[string]string{}
	var problems []string
	for i, command := range commands {
		for _, s := range []session{interactive, unattended} {
			id := fmt.Sprintf("toolu_introspect-%d-%d", i, s)
			want[id] = map[session]string{interactive: "ask", unattended: "blocked"}[s]
			if r := h.hook(t, bin, h.payload(t, call{kind: "shell", command: command, id: id}), s, ""); !blocks(r) {
				problems = append(problems, command+": the answer of "+want[id]+" does not block or prompt: "+r.String())
			}
		}
	}
	events, why := h.events(t, bin)
	if why != "" {
		return append(problems, why)
	}
	ids := make([]string, 0, len(want))
	for id := range want {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		switch e := decisionFor(events, id); {
		case e == nil:
			problems = append(problems, id+": not in guard log")
		case e["decision"] != want[id] || !strings.HasPrefix(str(e["rule_id"]), "builtin/guard-introspect"):
			problems = append(problems, id+": logged "+str(e["decision"])+" by "+str(e["rule_id"])+", want "+want[id]+" by builtin/guard-introspect")
		}
	}
	return problems
}
