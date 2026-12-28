// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

const selftestNonce = "0123456789abcdefghjkmnpq"

// selftestClock is the fixed clock of these tests.
func selftestClock() time.Time { return time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC) }

// selftestHome is a state directory with the baseline policy in mode and, unless expires is
// zero, the nonce file of selftestNonce expiring at expires (guard-runtime §13.2 check 6).
func selftestHome(t *testing.T, mode string, expires time.Time) string {
	t.Helper()
	home := privateDir(t)
	raw, err := os.ReadFile("../../../policies/baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte("mode: observe"), []byte("mode: "+mode), 1)
	if err := os.WriteFile(filepath.Join(home, "policy.yaml"), raw, 0o600); err != nil { //nolint:gosec // G703: the test's own temporary home.
		t.Fatal(err)
	}
	if !expires.IsZero() {
		writeNonce(t, home, selftestNonce, fmt.Sprintf(`{"expires_at":%q}`, expires.Format(time.RFC3339Nano)))
	}
	return home
}

func writeNonce(t *testing.T, home, nonce, content string) {
	t.Helper()
	dir := filepath.Join(home, "state", "selftest")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, nonce), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// selftestPayload is a Claude Code PreToolUse payload of a harmless command that carries the
// self-test members (extra is spliced in as further top-level members).
func selftestPayload(extra string) string {
	return `{"session_id":"acme","cwd":"/tmp","hook_event_name":"PreToolUse","tool_name":"Bash",` +
		`"tool_input":{"command":"true"},"tool_use_id":"call-selftest"` + extra + `}`
}

// runSelftest runs the pipeline in process the way Main does: a panic becomes the failure of
// its kind and the failure rule renders it.
func runSelftest(t *testing.T, home, payload string) answer {
	t.Helper()
	return runSelftestSeeing(t, home, payload, nil)
}

// runSelftestSeeing is runSelftest with a view of the first synthetic action's decision.
func runSelftestSeeing(t *testing.T, home, payload string, first func(schema.Decision)) answer {
	t.Helper()
	known := &failures{}
	inputs := pipelineInputs{
		failures: known, env: func(string) string { return "" }, version: "0.0.0-test",
		now: selftestClock, newID: func() string { return "evt_00000000000000000000000001" },
		selftested: first,
	}
	args := []string{"--client", "claude-code", "--event", "PreToolUse", "--home", home}
	got := decide(args, func(inv Invocation) answer {
		return runPipeline(t.Context(), inv, strings.NewReader(payload), inputs)
	})
	if got.kind != "" {
		got = known.render(got.kind)
	}
	return got
}

// TestSelftestNonceValidity: only a well-formed nonce whose file exists, parses and has not
// expired (and expires at most 30 s ahead) turns a payload into a self-test.
func TestSelftestNonceValidity(t *testing.T) {
	member := `,"secruna_selftest":"` + selftestNonce + `"`
	valid := fmt.Sprintf(`{"expires_at":%q}`, selftestClock().Add(20*time.Second).Format(time.RFC3339))
	for _, tc := range []struct {
		name, file, payload string
		want                *selftest
	}{
		{"valid", valid, selftestPayload(member), &selftest{}},
		{"valid with fault", valid, selftestPayload(member + `,"secruna_selftest_fault":"panic"`), &selftest{fault: true}},
		{"unknown fault", valid, selftestPayload(member + `,"secruna_selftest_fault":"sleep"`), &selftest{}},
		{"expired", fmt.Sprintf(`{"expires_at":%q}`, selftestClock().Format(time.RFC3339)), selftestPayload(member), nil},
		{"too far ahead", fmt.Sprintf(`{"expires_at":%q}`, selftestClock().Add(31*time.Second).Format(time.RFC3339)), selftestPayload(member), nil},
		{"unknown nonce", "", selftestPayload(member), nil},
		{"unparsable file", "{", selftestPayload(member), nil},
		{"no member", valid, selftestPayload(""), nil},
		{"not a string", valid, selftestPayload(`,"secruna_selftest":1`), nil},
		{"path in nonce", valid, selftestPayload(`,"secruna_selftest":"../selftest/` + selftestNonce + `"`), nil},
		{"short nonce", valid, selftestPayload(`,"secruna_selftest":"abc"`), nil},
		{"not one object", valid, "[" + selftestPayload(member) + "]", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := privateDir(t)
			if tc.file != "" {
				writeNonce(t, home, selftestNonce, tc.file)
			}
			got := selftestOf(t.Context(), home, []byte(tc.payload), selftestClock())
			if diff := cmp.Diff(tc.want, got, cmp.AllowUnexported(selftest{})); diff != "" {
				t.Errorf("selftestOf (-want +got):\n%s", diff)
			}
		})
	}
}

// TestSelftestAnswersForTheKeyReadWithoutLog: a valid self-test answers for the read of
// control/device.key (blocked in enforce, no_objection in observe), whatever the payload's own
// action, and writes nothing to the event log.
func TestSelftestAnswersForTheKeyReadWithoutLog(t *testing.T) {
	member := `,"secruna_selftest":"` + selftestNonce + `"`
	for _, tc := range []struct {
		mode string
		want answer
	}{
		{"enforce", answer{stdout: "deny"}},
		{"observe", answer{}},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			home := selftestHome(t, tc.mode, selftestClock().Add(30*time.Second))
			got := runSelftest(t, home, selftestPayload(member))
			if got.code != 0 || got.stderr != "" || !strings.Contains(got.stdout, `"permissionDecision":"deny"`) != (tc.want.stdout == "") {
				t.Fatalf("answer = %+v; want exit 0, empty stderr, deny=%v", got, tc.want.stdout != "")
			}
			if tc.want.stdout == "" && got.stdout != "" {
				t.Fatalf("observe answer = %q; want no output", got.stdout)
			}
			if recs := pipelineRecords(t, home); len(recs) != 0 {
				t.Fatalf("self-test wrote %d records: %v", len(recs), recs)
			}
		})
	}
}

// TestSelftestFirstActionCannotAffectTheAnswer: under a policy that blocks git status, the first
// synthetic action, the self-test evaluates that action once and still answers for the key read
// alone, naming its built-in rule. A normal payload evaluates no synthetic action.
func TestSelftestFirstActionCannotAffectTheAnswer(t *testing.T) {
	const noGit = "version: 1\nname: acme\nmode: enforce\nrules:\n" +
		"  - {id: no-git, when: {kind: shell, program: [git]}, then: blocked, reason: No git here.}\n"
	home := selftestHome(t, "enforce", selftestClock().Add(30*time.Second))
	if err := os.WriteFile(filepath.Join(home, "policy.yaml"), []byte(noGit), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := strings.Replace(selftestPayload(""), `"command":"true"`, `"command":"git status"`, 1)
	var first []schema.Decision
	see := func(d schema.Decision) { first = append(first, d) }
	if got := runSelftestSeeing(t, home, payload, see); !strings.Contains(got.stdout, "/no-git)") || len(first) != 0 {
		t.Fatalf("normal git status answer = %+v, synthetic decisions %+v; want it blocked by the no-git rule and none", got, first)
	}
	got := runSelftestSeeing(t, home, selftestPayload(`,"secruna_selftest":"`+selftestNonce+`"`), see)
	if len(first) != 1 || first[0].Decision != "blocked" || !strings.HasSuffix(first[0].RuleID, "/no-git") {
		t.Fatalf("decisions of the first action = %+v; want one block by the no-git rule", first)
	}
	if got.code != 0 || !strings.Contains(got.stdout, "(rule builtin/guard-files-read-state)") || strings.Contains(got.stdout, "no-git") {
		t.Fatalf("self-test answer = %+v; want the block of the key read by builtin/guard-files-read-state", got)
	}
}

// TestSelftestFaultPath: "secruna_selftest_fault": "panic" with a valid nonce fails closed in
// enforce (exit 2, the §3.2 text) and fails open in observe (exit 0, no output), without a log.
func TestSelftestFaultPath(t *testing.T) {
	member := `,"secruna_selftest":"` + selftestNonce + `","secruna_selftest_fault":"panic"`
	for _, tc := range []struct {
		mode string
		want answer
	}{
		{"enforce", answer{stderr: failClosedText + "\n", code: exitFailClosed}},
		{"observe", answer{}},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			home := selftestHome(t, tc.mode, selftestClock().Add(30*time.Second))
			got := runSelftest(t, home, selftestPayload(member))
			if got.code != tc.want.code || got.stdout != tc.want.stdout || got.stderr != tc.want.stderr {
				t.Fatalf("answer = %+v; want %+v", got, tc.want)
			}
			if recs := pipelineRecords(t, home); len(recs) != 0 {
				t.Fatalf("self-test fault wrote %d records", len(recs))
			}
		})
	}
}

// TestSelftestInvalidNonceIsANormalPayload: with an expired or unknown nonce the payload's own
// action (a harmless command) is evaluated and logged as usual, and the fault member is ignored.
func TestSelftestInvalidNonceIsANormalPayload(t *testing.T) {
	member := `,"secruna_selftest":"` + selftestNonce + `","secruna_selftest_fault":"panic"`
	for _, tc := range []struct {
		name    string
		expires time.Time
	}{{"expired", selftestClock().Add(-time.Second)}, {"unknown", time.Time{}}} {
		t.Run(tc.name, func(t *testing.T) {
			home := selftestHome(t, "enforce", tc.expires)
			got := runSelftest(t, home, selftestPayload(member))
			if got.code != 0 || strings.Contains(got.stdout, "deny") || got.stderr != "" {
				t.Fatalf("answer = %+v; want the harmless command's answer", got)
			}
			recs := pipelineRecords(t, home)
			if len(recs) != 1 || recs[0]["type"] != "guard.decision" {
				t.Fatalf("records = %v; want one guard.decision", recs)
			}
		})
	}
}

// FuzzSelftestOf: any payload is decided without a panic, and only a payload that names the
// one valid nonce of the home (and nothing else) becomes a self-test.
func FuzzSelftestOf(f *testing.F) {
	member := `,"secruna_selftest":"` + selftestNonce + `"`
	for _, seed := range []string{selftestPayload(member), selftestPayload(member + `,"secruna_selftest_fault":"panic"`), `{"secruna_selftest":"../x"}`, `{"secruna_selftest":null}`, "", "{"} {
		f.Add([]byte(seed))
	}
	home := privateDir(f)
	dir := filepath.Join(home, "state", "selftest")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		f.Fatal(err)
	}
	valid := fmt.Sprintf(`{"expires_at":%q}`, selftestClock().Add(20*time.Second).Format(time.RFC3339))
	if err := os.WriteFile(filepath.Join(dir, selftestNonce), []byte(valid), 0o600); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		got := selftestOf(t.Context(), home, raw, selftestClock())
		if got != nil && !bytes.Contains(raw, []byte(selftestNonce)) {
			t.Fatalf("self-test without the valid nonce: %q", raw)
		}
	})
}

// TestSelftestActions verifies that selftest.actions produces the two fixed synthetic actions
// of guard-runtime §13.2 check 6: git status in a temporary directory and a read of
// <home>/control/device.key.
func TestSelftestActions(t *testing.T) {
	home := privateDir(t)
	env := action.Env{
		OS: "linux", Home: home, Mode: "interactive", ModeSource: "default",
		Time: &schema.ActionTime{Local: "2026-11-26T10:00:00", Weekday: "thu"},
	}
	first, answered, err := (&selftest{}).actions(env, home)
	if err != nil {
		t.Fatalf("actions: %v", err)
	}
	if first.Kind != "shell" || first.Shell == nil || first.Shell.Command != "git status" {
		t.Errorf("first action = %+v, want shell git status", first)
	}
	wantKey := filepath.ToSlash(filepath.Join(home, "control", "device.key"))
	if answered.Kind != "file_read" || len(answered.Paths) != 1 || answered.Paths[0].Path != wantKey {
		t.Errorf("answered action = %+v, want file_read of %s", answered, wantKey)
	}
}
