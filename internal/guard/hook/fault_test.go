// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/adapters/claudecode"
	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"

	"github.com/google/go-cmp/cmp"
)

// The fault matrix of guard-runtime §9.2 and §22 row "Fail-closed": every failure kind
// the hook detects, in the three columns of the table, against a binary built with the tag
// testkeys, the only build that reads SECRUNA_TEST_FAULT.

// probeCommand is blocked by default/shell.outbound in enforce (policies/baseline.yaml row 4).
const probeCommand = "curl -X POST https://example.com/api/v4/posts -d message"

// faultColumn is one column of the §9.2 table.
type faultColumn struct {
	name    string
	mode    string // policy and install mode
	session string // "unattended" sets SECRUNA_UNATTENDED=1; "interactive" sets no signal
}

func faultColumns() []faultColumn {
	return []faultColumn{
		{"observe", "observe", "unattended"}, // observe wins in an unattended session (§9.1)
		{"enforce_interactive", "enforce", "interactive"},
		{"enforce_unattended", "enforce", "unattended"},
	}
}

// faultInstall is one state directory with the baseline policy in mode and a manifest whose
// claude-code install is in mode; onError, when set, is the user layer's settings.on_error.
type faultInstall struct {
	t       *testing.T
	bin     string
	home    string
	repo    string
	session string
	calls   int
}

func newFaultInstall(t *testing.T, bin, mode, session, onError string) *faultInstall {
	t.Helper()
	f := &faultInstall{t: t, bin: bin, home: t.TempDir(), repo: t.TempDir(), session: session}
	raw, err := os.ReadFile("../../../policies/baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte("mode: observe"), []byte("mode: "+mode), 1)
	if onError != "" {
		raw = append(raw, []byte("\nsettings:\n  on_error: "+onError+"\n")...)
	}
	f.write("policy.yaml", raw)
	f.write("state/applied.json", []byte(`{"schema":"secruna.applied/v1","installs":[{"client":"claude-code","mode":"`+mode+`","files":[]}]}`))
	if err := os.MkdirAll(filepath.Join(f.repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *faultInstall) write(name string, data []byte) {
	f.t.Helper()
	root, err := os.OpenRoot(f.home)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		f.t.Fatal(err)
	}
	if err := root.WriteFile(name, data, 0o600); err != nil {
		f.t.Fatal(err)
	}
}

// payload is a PreToolUse Bash payload with a fresh tool_use_id, so that no answer is
// served from the duplicate-registration store.
func (f *faultInstall) payload(command string) []byte {
	f.t.Helper()
	f.calls++
	raw, err := json.Marshal(map[string]any{
		"session_id": "acme-session", "cwd": f.repo, "permission_mode": "default", "hook_event_name": "PreToolUse",
		"tool_name": "Bash", "tool_input": map[string]any{"command": command}, "tool_use_id": fmt.Sprintf("toolu_%02d", f.calls),
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return raw
}

// run invokes the hook once. The session comes from the real signals of guard-runtime §5,
// not SECRUNA_TEST_SESSION: its source test_override is not a mode source the action and
// event schemas accept. The environment keeps no CI or unattended signal of its own.
func (f *faultInstall) run(fault string, stdin []byte) faultAnswer {
	f.t.Helper()
	cmd := exec.CommandContext(f.t.Context(), f.bin, "guard", "hook", "--client", "claude-code", "--event", "PreToolUse", "--home", f.home)
	ciNames := []string{
		"CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "TF_BUILD", "CIRCLECI",
		"TEAMCITY_VERSION", "BITBUCKET_BUILD_NUMBER", "CODEBUILD_BUILD_ID",
	}
	cmd.Env = slices.DeleteFunc(cmd.Environ(), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return slices.Contains(ciNames, name) || strings.HasPrefix(name, "SECRUNA_")
	})
	cmd.Env = append(cmd.Env, "SECRUNA_HOME="+f.home, "SECRUNA_TEST_FAULT="+fault)
	if f.session == "unattended" {
		cmd.Env = append(cmd.Env, "SECRUNA_UNATTENDED=1")
	}
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
		f.t.Fatal(err)
	}
	return faultAnswer{stdout.String(), stderr.String(), cmd.ProcessState.ExitCode()}
}

func (f *faultInstall) records(typ string) []map[string]any {
	f.t.Helper()
	var out []map[string]any
	for _, rec := range pipelineRecords(f.t, f.home) {
		if rec["type"] == typ {
			out = append(out, rec)
		}
	}
	return out
}

type faultAnswer struct {
	Stdout, Stderr string
	Code           int
}

// wantClosed is fail_closed: exit 2, the §3.2 text on standard error, nothing on standard output.
func wantClosed() faultAnswer {
	return faultAnswer{Stderr: claudecode.FailClosedMessage + "\n", Code: exitFailClosed}
}

// expectation is what one cell of the table answers: fail_open, fail_closed, or the computed
// decision (blocked in enforce, nothing in observe).
type expectation string

const (
	expectOpen     expectation = "fail_open"
	expectClosed   expectation = "fail_closed"
	expectDecision expectation = "decision"
)

func checkExpectation(t *testing.T, col faultColumn, want expectation, got faultAnswer) {
	t.Helper()
	switch {
	case want == expectOpen || want == expectDecision && col.mode == "observe":
		if diff := cmp.Diff(faultAnswer{}, got); diff != "" {
			t.Fatalf("%s: want exit 0 and no output (-want +got):\n%s", want, diff)
		}
	case want == expectClosed:
		if diff := cmp.Diff(wantClosed(), got); diff != "" {
			t.Fatalf("fail_closed (-want +got):\n%s", diff)
		}
	default:
		if got.Code != 0 || got.Stderr != "" || !strings.Contains(got.Stdout, `"permissionDecision":"deny"`) {
			t.Fatalf("computed decision not delivered: %+v", got)
		}
	}
}

// faultCase is one row of the §9.2 table: how to cause the failure, and the outcome per column.
type faultCase struct {
	kind  string
	cause func(f *faultInstall) faultAnswer
	want  map[string]expectation // by column name
	check func(t *testing.T, f *faultInstall, col faultColumn)
}

func uniform(e expectation) map[string]expectation {
	return map[string]expectation{"observe": e, "enforce_interactive": e, "enforce_unattended": e}
}

func generic() map[string]expectation {
	return map[string]expectation{"observe": expectOpen, "enforce_interactive": expectClosed, "enforce_unattended": expectClosed}
}

// warm makes the policy of f the last good one of its repository context and returns the
// compiled policy files.
func warm(f *faultInstall) []string {
	f.t.Helper()
	f.run("", f.payload("git status"))
	matches, err := filepath.Glob(filepath.Join(f.home, "state", "compiled", "*.json"))
	matches = slices.DeleteFunc(matches, func(m string) bool { return filepath.Base(m) == "index.json" })
	if err != nil || len(matches) == 0 {
		f.t.Fatalf("no compiled policy after a first call: %v", err)
	}
	return matches
}

func faultCases() []faultCase {
	return []faultCase{
		{kind: "policy_missing", want: generic(), cause: func(f *faultInstall) faultAnswer {
			if err := os.Remove(filepath.Join(f.home, "policy.yaml")); err != nil {
				f.t.Fatal(err)
			}
			return f.run("", f.payload(probeCommand))
		}, check: func(t *testing.T, f *faultInstall, _ faultColumn) {
			if len(f.records("guard.error")) == 0 {
				t.Error("policy_missing logged no guard.error")
			}
		}},
		{kind: "policy_invalid", want: uniform(expectDecision), cause: func(f *faultInstall) faultAnswer {
			warm(f)
			f.write("policy.yaml", []byte("version: 1\nrules: [ {id: broken\n"))
			return f.run("", f.payload(probeCommand))
		}, check: func(t *testing.T, f *faultInstall, _ faultColumn) {
			if len(f.records("guard.error")) == 0 {
				t.Error("policy_invalid logged no guard.error")
			}
		}},
		{kind: "compiled_cache_corrupt", want: uniform(expectDecision), cause: func(f *faultInstall) faultAnswer {
			for _, m := range warm(f) {
				if err := os.WriteFile(m, []byte(`{"corrupt":true}`), 0o600); err != nil {
					f.t.Fatal(err)
				}
			}
			return f.run("", f.payload(probeCommand))
		}},
		{kind: "evaluator_panic", want: generic(), cause: func(f *faultInstall) faultAnswer {
			return f.run("evaluator_panic", f.payload(probeCommand))
		}},
		{kind: "input_invalid", want: generic(), cause: func(f *faultInstall) faultAnswer {
			return f.run("", []byte(`{"session_id":"acme-session","tool_name":`))
		}},
		{kind: "input_too_large", want: generic(), cause: func(f *faultInstall) faultAnswer {
			return f.run("", bytes.Repeat([]byte("x"), 9<<20))
		}},
		{
			kind: "log_not_writable",
			want: map[string]expectation{"observe": expectDecision, "enforce_interactive": expectDecision, "enforce_unattended": expectClosed},
			cause: func(f *faultInstall) faultAnswer {
				return f.run("log_not_writable", f.payload(probeCommand))
			},
			check: func(t *testing.T, f *faultInstall, _ faultColumn) {
				var counted struct {
					Count int `json:"count"`
				}
				raw, err := os.ReadFile(filepath.Join(f.home, "state", "log-failures.json"))
				if err != nil || json.Unmarshal(raw, &counted) != nil || counted.Count != 1 {
					t.Errorf("state/log-failures.json does not count the failure: %v %q", err, raw)
				}
				if len(f.records("guard.decision")) != 0 {
					t.Error("a decision was recorded although the log was not writable")
				}
			},
		},
		{kind: "state_unreadable", want: uniform(expectDecision), cause: func(f *faultInstall) faultAnswer {
			f.write("state/pause.json", []byte("not json"))
			return f.run("", f.payload(probeCommand))
		}, check: func(t *testing.T, f *faultInstall, _ faultColumn) {
			if len(f.records("guard.decision")) != 1 {
				t.Error("state_unreadable: the decision was not taken and logged with the state read as absent")
			}
		}},
		{kind: "deadline_exceeded", want: generic(), cause: func(f *faultInstall) faultAnswer {
			return f.run("deadline_exceeded", f.payload(probeCommand))
		}},
	}
}

func TestFaultMatrix(t *testing.T) {
	bin := pipelineBinary(t, "testkeys")
	cases := faultCases()
	if len(cases)*len(faultColumns()) < 27 {
		t.Fatalf("the matrix has %d cells", len(cases)*len(faultColumns()))
	}
	for _, fc := range cases {
		for _, col := range faultColumns() {
			t.Run(fc.kind+"/"+col.name, func(t *testing.T) {
				f := newFaultInstall(t, bin, col.mode, col.session, "")
				got := fc.cause(f)
				checkExpectation(t, col, fc.want[col.name], got)
				if fc.check != nil {
					fc.check(t, f, col)
				}
			})
		}
	}
}

// TestFaultPanicRendering is acceptance criteria 2 and 3: an injected panic fails closed with
// exactly the §3.2 text in enforce, and answers nothing with exit 0 in observe.
func TestFaultPanicRendering(t *testing.T) {
	bin := pipelineBinary(t, "testkeys")
	for _, tc := range []struct {
		mode string
		want faultAnswer
	}{
		{"enforce", faultAnswer{Stderr: "Secruna Guard: BLOCKED — internal error, failing closed. Tell the user to run \"secruna guard doctor\".\n", Code: 2}},
		{"observe", faultAnswer{}},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			f := newFaultInstall(t, bin, tc.mode, "interactive", "")
			if diff := cmp.Diff(tc.want, f.run("evaluator_panic", f.payload(probeCommand))); diff != "" {
				t.Fatalf("(-want +got):\n%s", diff)
			}
		})
	}
}

// TestFaultOnErrorUserLayer is acceptance criterion 4, user layer: on_error allow turns an
// enforce-interactive failure into fail_open, but not an unattended one.
func TestFaultOnErrorUserLayer(t *testing.T) {
	bin := pipelineBinary(t, "testkeys")
	for _, tc := range []struct {
		session string
		want    faultAnswer
	}{
		{"interactive", faultAnswer{}},
		{"unattended", wantClosed()},
	} {
		t.Run(tc.session, func(t *testing.T) {
			f := newFaultInstall(t, bin, "enforce", tc.session, "allow")
			if diff := cmp.Diff(tc.want, f.run("evaluator_panic", f.payload(probeCommand))); diff != "" {
				t.Fatalf("(-want +got):\n%s", diff)
			}
		})
	}
}

// compiledFrom merges and compiles the documents as the cache does, with a trusted repository.
func compiledFrom(t *testing.T, docs map[policy.Layer]string) *policy.Compiled {
	t.Helper()
	builtin, err := selfprotect.Builtin(selfprotect.Host{OS: "linux", Home: "/home/alice", GuardHome: "/home/alice/.secruna"})
	if err != nil {
		t.Fatal(err)
	}
	sources := []policy.Source{{Doc: builtin}}
	digests := map[string]string{}
	for _, layer := range []policy.Layer{policy.LayerSystem, policy.LayerUser, policy.LayerRepo} {
		text, ok := docs[layer]
		if !ok {
			continue
		}
		doc, err := policy.Parse([]byte(text), policy.Options{File: string(layer), Layer: layer})
		if err != nil {
			t.Fatal(err)
		}
		sources = append(sources, policy.Source{Doc: doc})
		digests[string(layer)] = policy.Digest([]byte(text))
	}
	c, err := policy.Compile(policy.Merge(sources, policy.MergeOptions{RepoTrusted: true}), policy.CompileOptions{
		Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: digests,
		InputsDigest: policy.Digest([]byte("inputs")), CompiledAt: "2026-11-28T00:00:00Z", SecrunaVersion: "0.0.0-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestFaultRuleFromPolicy covers §9.1 rules 1 and 3 on compiled policies: observe only without
// a rule in enforce, and on_error allow only from the system or user layer and only interactive.
func TestFaultRuleFromPolicy(t *testing.T) {
	interactive, unattended := &Session{Mode: ModeInteractive}, &Session{Mode: ModeUnattended}
	const allow = "version: 1\nname: u\nmode: enforce\nsettings: {on_error: allow}\n"
	for _, tc := range []struct {
		name    string
		docs    map[policy.Layer]string
		session *Session
		open    bool
	}{
		{"observe policy", map[policy.Layer]string{policy.LayerUser: "version: 1\nname: u\nmode: observe\n"}, unattended, true},
		{"observe policy with an enforce rule", map[policy.Layer]string{policy.LayerUser: "version: 1\nname: u\nmode: observe\nrules:\n  - {id: r, when: {kind: shell}, then: blocked, reason: x, mode: enforce}\n"}, interactive, false},
		{"enforce, no on_error", map[policy.Layer]string{policy.LayerUser: "version: 1\nname: u\nmode: enforce\n"}, interactive, false},
		{"user on_error allow, interactive", map[policy.Layer]string{policy.LayerUser: allow}, interactive, true},
		{"user on_error allow, unattended", map[policy.Layer]string{policy.LayerUser: allow}, unattended, false},
		{"user on_error allow, session unknown", map[policy.Layer]string{policy.LayerUser: allow}, nil, false},
		{"system on_error allow, interactive", map[policy.Layer]string{policy.LayerSystem: allow}, interactive, true},
		{"repo on_error allow has no effect", map[policy.Layer]string{policy.LayerUser: "version: 1\nname: u\nmode: enforce\n", policy.LayerRepo: "version: 1\nname: r\nmode: enforce\nsettings: {on_error: allow}\n"}, interactive, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := failureRuleFor(compiledFrom(t, tc.docs), tc.session).open(); got != tc.open {
				t.Fatalf("open = %v, want %v", got, tc.open)
			}
		})
	}
	if (failureRule{}).open() {
		t.Fatal("the zero rule (nothing known) fails open")
	}
}

// TestFaultReleaseBuildIgnoresSwitch is acceptance criterion 5: a build without the tag
// testkeys neither reads SECRUNA_TEST_FAULT nor contains the name of the variable.
func TestFaultReleaseBuildIgnoresSwitch(t *testing.T) {
	bin := pipelineBinary(t, "")
	raw, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("SECRUNA_TEST_FAULT")) {
		t.Error("the release binary contains the name SECRUNA_TEST_FAULT")
	}
	for _, fault := range []string{"evaluator_panic", "deadline_exceeded", "log_not_writable"} {
		t.Run(fault, func(t *testing.T) {
			// A loaded CI machine can hit the real 2,000 ms deadline, whose answer is the same
			// bytes as a build that obeyed deadline_exceeded. A build that obeys the switch
			// stalls on every run, so only that exact answer is retried, in a fresh install.
			deadlineHit := faultAnswer{Stderr: deadlineMessage(), Code: 2}
			var f *faultInstall
			var got faultAnswer
			for range 3 {
				f = newFaultInstall(t, bin, "enforce", "interactive", "")
				if got = f.run(fault, f.payload(probeCommand)); got != deadlineHit {
					break
				}
			}
			if got.Code != 0 || got.Stderr != "" || !strings.Contains(got.Stdout, `"permissionDecision":"deny"`) || len(f.records("guard.decision")) != 1 {
				t.Fatalf("the release build acted on SECRUNA_TEST_FAULT=%s: %+v", fault, got)
			}
		})
	}
}

// A deadline answer uses only state already published by the pipeline. Reading a
// newly available manifest here would let a stalled disk stall the watchdog too.
func TestWatchdogDoesNotLoadFailurePolicy(t *testing.T) {
	f := newFaultInstall(t, "", "observe", "unattended", "")
	known := &failures{home: f.home, client: "claude-code", event: "PreToolUse"}
	rec, out := newRecorder()
	out.failures = known
	deadline := make(chan time.Time, 1)
	deadline <- time.Time{}
	out.watchdog(deadline)
	if got := <-rec.exits; got != 2 || rec.stdout.Len() != 0 || rec.stderr.String() != deadlineMessage() {
		t.Fatalf("unprepared watchdog: code=%d stdout=%q stderr=%q", got, rec.stdout.String(), rec.stderr.String())
	}
}

func TestFaultObserveUnattendedRecordsWould(t *testing.T) {
	f := newFaultInstall(t, pipelineBinary(t, "testkeys"), "observe", "unattended", "")
	if diff := cmp.Diff(faultAnswer{}, f.run("evaluator_panic", f.payload(probeCommand))); diff != "" {
		t.Fatal(diff)
	}
	recs := f.records("guard.decision")
	if len(recs) != 1 {
		t.Fatalf("want one failure decision, got %v", recs)
	}
	rec := recs[0]
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(schema.EventV1, raw); err != nil {
		t.Fatal(err)
	}
	would, _ := rec["would"].(map[string]any)
	failure, _ := rec["failure"].(map[string]any)
	if rec["resolution"] != "internal_error" || rec["enforced"] != false || rec["mode"] != "observe" || rec["session_mode"] != "unattended" || would["decision"] != "blocked" || failure["kind"] != "evaluator_panic" {
		t.Fatalf("missing observe failure evidence: %v", rec)
	}
}

// Deadline delivery must neither wait for the pipeline mutex nor reload files.
func TestWatchdogUsesPublishedFailureRule(t *testing.T) {
	for _, mode := range []string{"observe", "enforce"} {
		t.Run(mode, func(t *testing.T) {
			f := newFaultInstall(t, "", mode, "unattended", "")
			known := &failures{home: f.home, client: "claude-code", event: "PreToolUse"}
			known.prepare(t.Context())
			f.write("state/applied.json", []byte("unreadable"))
			known.mu.Lock()
			defer known.mu.Unlock()
			rec, out := newRecorder()
			out.failures = known
			deadline := make(chan time.Time, 1)
			deadline <- time.Time{}
			out.watchdog(deadline)
			got := faultAnswer{Code: <-rec.exits, Stdout: rec.stdout.String(), Stderr: rec.stderr.String()}
			want := wantClosed()
			if mode == "observe" {
				want = faultAnswer{}
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Fatal(diff)
			}
		})
	}
}
