// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"go.yaml.in/yaml/v3"
)

const (
	realCorpus   = "../../../testdata/fixtures/hook-payloads"
	realPolicies = "../../../policies"
)

// Event log lines as the real hook appends them to <home>/events/<day>.jsonl (shortened to the members the gate reads).
const (
	decisionRecord = `{"type":"guard.decision","decision":"ask","mode":"observe","native_event":"PreToolUse"}`
	failureRecord  = `{"type":"guard.decision","decision":"blocked","rule_id":"builtin/internal-error","failure":{"kind":"input_invalid"}}`
	routedRecord   = `{"type":"guard.decision","decision":"ask","mode":"enforce","native_event":"PreToolUse","resolution":"local_grant_pending","route":"approvers:release"}`
	tamperRecord   = `{"type":"guard.tamper.detected","findings":[{"key":"SECRUNA_HOME","state":"env_redirect"}]}`
)

// fakeHook stands in for the traced hook: it checks the command line and the home that the driver prepared, records
// the call and its stdin, writes the compiled cache that a real hook leaves behind, appends record (if set) to the
// home's event log as the real hook logs its decision (none for an empty stdin, which the real hook refuses), and fails
// the payloads named in leak the way checkTrace fails a connection.
type fakeHook struct {
	calls   []string
	stdin   []string
	leak    string
	compile bool
	record  string
}

func (f *fakeHook) trace(_ context.Context, inv invocation, proxy string) (string, error) {
	args := inv.args
	if len(args) != 8 || args[0] != "guard" || args[1] != "hook" || args[2] != "--client" || args[4] != "--event" ||
		args[6] != "--home" || args[7] != inv.home || inv.code != 0 || !slices.Equal(inv.codes, []int{2}) || proxy != "" {
		return "", fmt.Errorf("unexpected hook invocation %q", args)
	}
	home := inv.home
	policy, err := os.ReadFile(filepath.Join(home, "policy.yaml"))
	if err != nil || len(policy) == 0 {
		return "", errors.New("home without a policy")
	}
	f.calls = append(f.calls, filepath.Base(home)+" "+args[3]+"/"+args[5])
	f.stdin = append(f.stdin, inv.stdin)
	if f.leak != "" && len(f.calls) == 7 {
		return "", errors.New("secruna guard hook: connection or DNS attempt: 192.0.2.53")
	}
	if f.compile {
		dir := filepath.Join(home, "state", "compiled")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(dir, "index.json"), []byte("{}"), 0o600); err != nil {
			return "", err
		}
	}
	if f.record != "" && inv.stdin != "" {
		dir := filepath.Join(home, "events")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
		log, err := os.OpenFile(filepath.Join(dir, "2026-12-05.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			return "", err
		}
		defer func() { _ = log.Close() }()
		if _, err := log.WriteString(f.record + "\n"); err != nil {
			return "", err
		}
	}
	return "", nil
}

// corpusFiles counts the payloads independently of the driver's glob, so a payload outside <client>/<event>/ is seen.
func corpusFiles(t *testing.T, dir string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err == nil && !e.IsDir() && strings.HasSuffix(path, ".json") {
			rel, _ := filepath.Rel(dir, path)
			files = append(files, filepath.ToSlash(rel))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// NFR-3.2: the hook runs over every payload of the corpus with every shipped policy, none of which routes to
// approvers; each run gets its own payload, byte for byte, on stdin and is traced and logged as zero connections and
// zero DNS queries.
func TestHookCorpusZeroConnections(t *testing.T) {
	t.Parallel()
	payloads := corpusFiles(t, realCorpus)
	if len(payloads) < minHookPayloads {
		t.Fatalf("corpus has %d payloads, want at least %d", len(payloads), minHookPayloads)
	}
	policies, err := filepath.Glob(filepath.Join(realPolicies, "*.yaml"))
	if err != nil || len(policies) == 0 {
		t.Fatalf("no policies: %v", err)
	}
	var out bytes.Buffer
	hook := &fakeHook{compile: true, record: decisionRecord}
	d := driver{dir: t.TempDir(), out: &out, traceCommand: hook.trace}
	if err := d.hookCorpus(context.Background(), realCorpus, realPolicies); err != nil {
		t.Fatal(err)
	}
	var want, stdin, lines []string
	for _, p := range policies {
		name := strings.TrimSuffix(filepath.Base(p), ".yaml")
		for _, payload := range payloads {
			client, rest, _ := strings.Cut(payload, "/")
			event, _, _ := strings.Cut(rest, "/")
			body, err := os.ReadFile(filepath.Join(realCorpus, filepath.FromSlash(payload)))
			if err != nil {
				t.Fatal(err)
			}
			want = append(want, "hook-"+name+" "+client+"/"+event)
			stdin = append(stdin, string(body))
			lines = append(lines, "hook: "+name+".yaml "+payload+": "+hookNote)
		}
	}
	if diff := cmp.Diff(want, hook.calls); diff != "" {
		t.Errorf("hook calls (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(stdin, hook.stdin); diff != "" {
		t.Errorf("payloads on stdin (-want +got):\n%s", diff)
	}
	lines = append(lines, fmt.Sprintf("hook corpus: %d payloads x %d policies without approver routes: 0 connections, 0 DNS queries", len(payloads), len(policies)))
	if diff := cmp.Diff(lines, strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")); diff != "" {
		t.Errorf("log (-want +got):\n%s", diff)
	}
	if err := verifyHookLog(lines); err != nil {
		t.Errorf("the driver's own log is refused: %v", err)
	}
}

// Negative controls of the corpus run: a connection on one payload, a corpus below the minimum, a policy that
// routes to approvers, no policy at all and a hook that never compiled its policy must each fail.
func TestHookCorpusNegativeControls(t *testing.T) {
	t.Parallel()
	corpusOf := func(payloads int, body string) string {
		corpus := t.TempDir()
		dir := filepath.Join(corpus, "claude-code", "PreToolUse")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for i := range payloads {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%03d.json", i)), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return corpus
	}
	small, empty := corpusOf(minHookPayloads-1, "{}"), corpusOf(minHookPayloads, "")
	policyDir := func(text string) string {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "routed.yaml"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	approvers := policyDir(routedPolicy("approvers"))
	// The key spelled with a YAML escape: the parsed policy routes to approvers although the text never names them.
	escaped := policyDir(routedPolicy(`"appr\x6fvers"`))
	unparsable := policyDir("version: 1\nname: extended\nextends: other.yaml\n")
	for _, tc := range []struct {
		name, corpus, policies, want string
		hook                         *fakeHook
	}{
		{"connection on one payload", realCorpus, realPolicies, "connection or DNS attempt: 192.0.2.53", &fakeHook{leak: "yes", compile: true, record: decisionRecord}},
		{"corpus below the minimum", small, realPolicies, "fewer than 180", &fakeHook{compile: true, record: decisionRecord}},
		{"missing corpus", filepath.Join(small, "absent"), realPolicies, "fewer than 180", &fakeHook{compile: true, record: decisionRecord}},
		{"approver routes", realCorpus, approvers, "routes to approvers", &fakeHook{compile: true, record: decisionRecord}},
		{"escaped approver key", realCorpus, escaped, "routes to approvers", &fakeHook{compile: true, record: decisionRecord}},
		{"unparsable policy", realCorpus, unparsable, "does not parse", &fakeHook{compile: true, record: decisionRecord}},
		{"no policy", realCorpus, t.TempDir(), "no policy", &fakeHook{compile: true, record: decisionRecord}},
		{"policy never compiled", realCorpus, realPolicies, "never compiled", &fakeHook{record: decisionRecord}},
		// A hook that compiles once and then refuses every payload (invalid input, empty stdin) logs no decision.
		{"no decision logged", realCorpus, realPolicies, "logged 0 local decisions", &fakeHook{compile: true}},
		{"empty payloads", empty, realPolicies, "logged 0 local decisions", &fakeHook{compile: true, record: decisionRecord}},
		// A refusal of the failure rule is logged as a decision with a failure member, not as a policy decision.
		{"failure decisions", realCorpus, realPolicies, "unexpected hook record", &fakeHook{compile: true, record: failureRecord}},
		// A SECRUNA_HOME that differs from --home is recorded as env_redirect tampering.
		{"env redirect", realCorpus, realPolicies, "unexpected hook record", &fakeHook{compile: true, record: tamperRecord}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			d := driver{dir: t.TempDir(), out: &out, traceCommand: tc.hook.trace}
			err := d.hookCorpus(context.Background(), tc.corpus, tc.policies)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if strings.Contains(out.String(), "hook corpus:") {
				t.Fatalf("summary written for a failed run: %s", out.String())
			}
			if tc.hook.leak != "" && !strings.Contains(err.Error(), "/") {
				t.Fatalf("the failing payload is not named: %v", err)
			}
		})
	}
}

// NFR-0.1, NFR-3.2: on a device that is not enrolled, the hook answers an Ask that a rule routes to approvers with a
// local decision and contacts nothing. The run counts only when the log proves that very decision; the negative
// controls are a connection, no decision, a decision that no approver route made, one answered as on an enrolled
// device, two decisions and a refusal of the failure rule.
func TestHookApproverRoute(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, want string
		hook       fakeHook
	}{
		{"routed", "", fakeHook{record: routedRecord}},
		{"connection", "connection or DNS attempt: 192.0.2.53", fakeHook{leak: "yes", calls: make([]string, 6), record: routedRecord}}, // the seventh call leaks
		{"no decision", "0 decisions", fakeHook{}},
		{"local ask", "not decided by the approver route", fakeHook{record: strings.Replace(routedRecord, "approvers:release", "self", 1)}},
		{"asked Control", "not decided by the approver route", fakeHook{record: strings.Replace(routedRecord, "local_grant_pending", "unreachable_denied", 1)}},
		{"two decisions", "2 decisions", fakeHook{record: routedRecord + "\n" + routedRecord}},
		{"failure decision", "unexpected hook record", fakeHook{record: failureRecord}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			d := driver{dir: t.TempDir(), out: &out, traceCommand: tc.hook.trace}
			err := d.hookRouted(context.Background())
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) || out.Len() != 0 {
					t.Fatalf("got %v and log %q, want %q and no log", err, out.String(), tc.want)
				}
				return
			}
			if err != nil || out.String() != hookRouteLine+"\n" {
				t.Fatalf("err %v, log %q", err, out.String())
			}
			policy, err := os.ReadFile(filepath.Join(d.dir, "hook-routed", "policy.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			if routed, err := routesToApprovers(string(policy)); err != nil || !routed {
				t.Fatalf("the policy of the run routes nothing to approvers: %v", err)
			}
			if _, err := os.Stat(filepath.Join(d.dir, "hook-routed", "control")); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("the home of the run is enrolled: %v", err)
			}
		})
	}
}

// routedPolicy is a valid policy whose one rule asks the approver group release, with key as the spelling of the
// approvers key.
func routedPolicy(key string) string {
	return "version: 1\nname: routed\nmode: enforce\nrules:\n  - id: install-approvers\n" +
		"    when: { kind: shell, tags: [install] }\n    then: { ask: { " + key + ": release } }\n    reason: \"Needs a release approver.\"\n"
}

// A policy without an approver route runs even when a comment or a reason names approvers: the route is read from
// the parsed policy, not from its text.
func TestHookCorpusApproverWordAccepted(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	text := "# No rule routes to approvers.\nversion: 1\nname: local\nmode: enforce\nrules:\n  - id: install-self\n" +
		"    when: { kind: shell, tags: [install] }\n    then: ask\n    reason: \"Local ask, no approvers.\"\n"
	if err := os.WriteFile(filepath.Join(dir, "local.yaml"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	hook := &fakeHook{compile: true, record: decisionRecord}
	d := driver{dir: t.TempDir(), out: &out, traceCommand: hook.trace}
	if err := d.hookCorpus(context.Background(), realCorpus, dir); err != nil {
		t.Fatal(err)
	}
}

// The traced hook gets SECRUNA_HOME equal to its --home, so it evaluates the payload without an env_redirect finding;
// every other traced command keeps the fixture home. Negative control: an invocation without a home of its own gets
// the fixture home, which differs from the hook's --home.
func TestHookTraceHome(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "run")
	home := filepath.Join(dir, "hook-strict")
	inv := hookInvocation("cursor", "beforeShellExecution", home, "{}")
	if want := []string{"guard", "hook", "--client", "cursor", "--event", "beforeShellExecution", "--home", home}; !slices.Equal(inv.args, want) {
		t.Fatalf("args %q, want %q", inv.args, want)
	}
	if inv.stdin != "{}" || !slices.Equal(inv.codes, []int{2}) {
		t.Fatalf("payload or exit codes not set: %+v", inv)
	}
	secrunaHome := func(env []string) []string {
		var got []string
		for _, kv := range env {
			if v, ok := strings.CutPrefix(kv, "SECRUNA_HOME="); ok {
				got = append(got, v)
			}
		}
		return got
	}
	if got := secrunaHome(traceEnv(dir, inv, "")); !slices.Equal(got, []string{home}) {
		t.Fatalf("hook SECRUNA_HOME %q, want exactly %q", got, home)
	}
	other := invocation{args: []string{"guard", "status", "--json"}, code: 1}
	// The fixture's SECRUNA_HOME is its documented default, $HOME/.secruna, where the fixture's policy lies.
	if got := secrunaHome(traceEnv(dir, other, "127.0.0.1:1234")); !slices.Equal(got, []string{filepath.Join(dir, "home", ".secruna")}) {
		t.Fatalf("command SECRUNA_HOME %q, want the fixture home's .secruna", got)
	}
	if got := secrunaHome(traceEnv(dir, invocation{args: inv.args}, "")); slices.Equal(got, []string{home}) {
		t.Fatal("negative control: an invocation without its own home must not get the hook's --home")
	}
	if env := traceEnv(dir, other, "127.0.0.1:1234"); !slices.Contains(env, "HTTPS_PROXY=http://127.0.0.1:1234") {
		t.Fatalf("proxy not set: %q", env)
	}
}

// Every guard command except the hook runs with an approver-routed policy behind the recording proxy; a recorded
// host that PRIVACY.md does not list for it fails, and a clean run logs "recorded hosts none".
func TestGuardCommandsBehindProxy(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"guard", "guard apply", "guard status"} {
		if !proxied(key) {
			t.Errorf("%s does not run behind the recording proxy", key)
		}
	}
	for _, key := range []string{"guard hook", "scan", "feed update", "guardian"} {
		if proxied(key) {
			t.Errorf("%s runs behind the recording proxy", key)
		}
	}
	for _, tc := range []struct {
		name  string
		hosts []string
		want  string
	}{
		{"none", nil, ""},
		{"undocumented host", []string{"control.example.com:443"}, "undocumented proxy host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			closed := false
			d := driver{
				out: &out, scripted: true,
				startProxy: func(context.Context) (recordingProxy, error) {
					return recordingProxy{address: "127.0.0.1:1234", hosts: func() []string { return tc.hosts }, close: func() { closed = true }}, nil
				},
				traceCommand: func(_ context.Context, _ invocation, proxy string) (string, error) {
					if proxy != "127.0.0.1:1234" {
						t.Fatal("guard command traced without the recording proxy")
					}
					return "", nil
				},
			}
			err := d.proxied(context.Background(), invocation{args: []string{"guard", "status", "--json"}, code: 1}, nil)
			if !closed {
				t.Fatal("proxy not closed")
			}
			if tc.want == "" {
				if err != nil || out.String() != "case: secruna guard status --json: recorded hosts none\n" {
					t.Fatalf("err %v, log %q", err, out.String())
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	// The fixture home holds a policy with an approver route, so the guard commands read one.
	dir := t.TempDir()
	if err := fixture(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	policy, err := os.ReadFile(filepath.Join(dir, "home", ".secruna", "policy.yaml"))
	if err != nil || !strings.Contains(string(policy), "approvers:") {
		t.Fatalf("fixture home has no approver-routed policy: %v", err)
	}
	apply, err := cases("guard apply")
	// The dry run must print the compilation of the fixture's enforce policy (the default mode is observe), and it
	// takes --allow-fail-open only because no Claude Code version is detectable in the fixture: without it, enforce
	// refuses before the plan (TestRealBinaryCorpusRun runs both against the real binary).
	if err != nil || !slices.ContainsFunc(apply, func(c invocation) bool {
		return slices.Contains(c.args, "--dry-run") && c.code == 0 && c.await == "claude-code: mode enforce, policy sha256:"
	}) {
		t.Fatalf("guard apply never compiles the approver-routed policy: %v", err)
	}
}

// guardPrivacy is a privacy table with the rows the hook corpus and the proxied guard commands need.
const guardPrivacy = "| `secruna` | `secruna guard status` | none | — | — |\n" +
	"| `secruna` | `secruna guard hook` | none | — | — |\n" +
	"| `secruna` | " + otherInvocations + " | none | — | — |\n"

func guardTranscript(t *testing.T, payloads int) []string {
	t.Helper()
	var lines []string
	for _, key := range []string{"guard status", otherInvocations} {
		commands, err := cases(key)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range commands {
			name := "case: secruna " + strings.Join(c.args, " ")
			if proxied(key) {
				lines = append(lines, name+": 0 connections outside the recording proxy", name+": recorded hosts none")
			} else {
				lines = append(lines, name+": 0 connections")
			}
			lines = append(lines, name+": "+executionNote(c))
		}
	}
	lines = append(lines, hookRouteLine)
	for i := range payloads {
		lines = append(lines, fmt.Sprintf("hook: baseline.yaml claude-code/PreToolUse/%03d.json: %s", i, hookNote))
	}
	return append(lines, fmt.Sprintf("hook corpus: %d payloads x 1 policies without approver routes: 0 connections, 0 DNS queries", payloads))
}

// The CI transcript must hold the hook corpus summary for at least 180 payloads, one line per payload and policy,
// the approver-routed call and the proxy recording of every guard command; the guard hook row of PRIVACY.md is required.
func TestHookTranscript(t *testing.T) {
	complete := guardTranscript(t, minHookPayloads)
	join := func(lines []string) string { return strings.Join(lines, "\n") + "\n" }
	verifyTranscriptCLI(t, guardPrivacy, join(complete), 0)
	summary := len(complete) - 1
	for _, tc := range []struct {
		name, privacy, log string
	}{
		{"no guard hook row", strings.Replace(guardPrivacy, "| `secruna` | `secruna guard hook` | none | — | — |\n", "", 1), join(complete)},
		{"no summary", guardPrivacy, join(complete[:summary])},
		{"two summaries", guardPrivacy, join(append(slices.Clone(complete), complete[summary]))},
		{"below the minimum", guardPrivacy, join(guardTranscript(t, minHookPayloads-1))},
		{"one payload line missing", guardPrivacy, join(slices.Delete(slices.Clone(complete), summary-1, summary))},
		{"one payload line repeated", guardPrivacy, join(slices.Replace(slices.Clone(complete), summary-1, summary, complete[summary-2]))},
		{"a connection", guardPrivacy, strings.Replace(join(complete), "001.json: 0 connections", "001.json: 1 connections", 1)},
		{"no approver-routed call", guardPrivacy, strings.Replace(join(complete), hookRouteLine+"\n", "", 1)},
		{"two approver-routed calls", guardPrivacy, join(append(slices.Clone(complete), hookRouteLine))},
		{"a connection of the approver-routed call", guardPrivacy, strings.Replace(join(complete), hookRouteLine, strings.Replace(hookRouteLine, "0 connections", "1 connections", 1), 1)},
		{"no proxy recording", guardPrivacy, strings.ReplaceAll(join(complete), ": recorded hosts none", ": recorded hosts skipped")},
		{"guard status without the proxy", guardPrivacy, strings.ReplaceAll(join(complete), " outside the recording proxy", "")},
	} {
		t.Run(tc.name, func(t *testing.T) { verifyTranscriptCLI(t, tc.privacy, tc.log, 1) })
	}
}

// NFR-0.2: the offline job runs the Guard and pkg suites in a new network namespace with no interface up, as the
// runner's user. Each sabotage of the job must be found.
func TestOfflineCI(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("../../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	var doc ciWorkflow
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if problems := offlineJobProblems(doc); len(problems) != 0 {
		t.Fatal(problems)
	}
	for _, sabotage := range []struct{ name, from, to string }{
		{"no namespace", "sudo unshare --net", "sudo"},
		{"interface check removed", `test -z "$(ip -o link show up)"`, "true"},
		{"suite narrowed", "./internal/guard/... ./pkg/...", "./pkg/..."},
		{"tolerated failure", "", ""},
		{"swallowed failure", "./internal/guard/... ./pkg/...\n", "./internal/guard/... ./pkg/... || true\n"},
		{"suite commented out", "tools/go test -race -count=1 ./internal", "# tools/go test -race -count=1 ./internal"},
		{"suite never run", "test -z \"$(ip -o link show up)\"\n", "test -z \"$(ip -o link show up)\"\n              exit 0\n"},
	} {
		var broken ciWorkflow
		if err := yaml.Unmarshal(data, &broken); err != nil {
			t.Fatal(err)
		}
		job := broken.Jobs["offline"]
		for i := range job.Steps {
			if sabotage.from == "" {
				job.Steps[i].ContinueOnError = true
			} else {
				job.Steps[i].Run = strings.ReplaceAll(job.Steps[i].Run, sabotage.from, sabotage.to)
			}
		}
		broken.Jobs["offline"] = job
		if len(offlineJobProblems(broken)) == 0 {
			t.Errorf("sabotage %q accepted", sabotage.name)
		}
	}
}

// offlineScript is the offline step's run script with each line trimmed: a new network namespace entered as the
// runner's user under sh -eu, only the loopback interface and none up, then the Guard and pkg suites as its last
// command, so the step's exit status is the suites'.
func offlineScript() []string {
	return []string{
		`sudo unshare --net -- setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups -- \`,
		`env "PATH=$PATH" "HOME=$HOME" sh -eu -c '`,
		"ip -o link show",
		`test "$(ip -o link show | wc -l)" -eq 1`,
		`test -z "$(ip -o link show up)"`,
		"tools/go test -race -count=1 ./internal/guard/... ./pkg/...",
		"'",
	}
}

func offlineJobProblems(doc ciWorkflow) []string {
	job, ok := doc.Jobs["offline"]
	if !ok {
		return []string{"CI has no offline job"}
	}
	var problems []string
	if job.RunsOn != "ubuntu-24.04" {
		problems = append(problems, "offline must run on ubuntu-24.04")
	}
	found := false
	for _, step := range job.Steps {
		if step.ContinueOnError {
			problems = append(problems, "offline step tolerates failure: "+step.Name)
		}
		// The step is exactly this script, line by line: a test command that is commented out, never reached or
		// followed by "|| true" changes a line and is refused.
		var lines []string
		for _, line := range strings.Split(strings.TrimSpace(step.Run), "\n") {
			lines = append(lines, strings.TrimSpace(line))
		}
		found = found || slices.Equal(lines, offlineScript())
	}
	if !found {
		problems = append(problems, "offline lacks one step that runs the Guard and pkg suites in an empty network namespace")
	}
	return problems
}
