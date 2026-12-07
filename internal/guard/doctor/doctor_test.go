// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/platform/fslock"
)

// The doctor integration test (guard-runtime §22 row "doctor round trip"): the built
// binary is registered in fixture installs of each client, doctor runs the registered command
// lines, and injected defects (missing binary, missing fail-closed key, a hook that answers
// wrongly) each give fail with a remedy and one guard.error code.

// secrunaBinary builds cmd/secruna into a temporary directory of the test.
func secrunaBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "secruna")
	out, err := exec.CommandContext(t.Context(), "../../../tools/go", "build", "-ldflags=-X main.version=0.0.0-test", "-o", bin, "../../../cmd/secruna").CombinedOutput()
	if err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	return bin
}

// fixture is one install of one client in a fresh state directory.
type fixture struct {
	home, file string
}

// event is one registration the fixture writes: its event name, timeout and whether the
// enforce install carries the client's fail-closed key on it.
type event struct {
	name       string
	timeout    int
	failClosed bool
}

func fixtureEvents(client string) []event {
	switch client {
	case "cursor":
		return []event{{"preToolUse", 120, true}, {"beforeShellExecution", 120, true}, {"beforeMCPExecution", 120, true}, {"beforeReadFile", 120, true}, {"postToolUse", 10, false}, {"postToolUseFailure", 10, false}, {"sessionStart", 10, false}}
	case "codex":
		return []event{{"PreToolUse", 120, false}, {"PostToolUse", 10, false}, {"SessionStart", 10, false}}
	}
	return []event{{"PreToolUse", 120, true}, {"PostToolUse", 10, false}, {"PostToolUseFailure", 10, false}, {"SessionStart", 10, false}, {"ConfigChange", 10, false}}
}

// clientFile renders the hook file of client as the compilers write it (B.1-B.3): Claude Code
// with command and args, Cursor and Codex with one quoted command line.
func clientFile(t *testing.T, client, bin, home string, enforce, dropFailClosed bool) []byte {
	t.Helper()
	hooks := map[string]any{}
	for _, e := range fixtureEvents(client) {
		fc := enforce && e.failClosed && (!dropFailClosed || e.name != fixtureEvents(client)[0].name)
		line := "'" + bin + "' guard hook --client " + client + " --event " + e.name + " --home '" + home + "'"
		switch client {
		case "claude-code":
			h := map[string]any{"type": "command", "command": bin, "args": []string{"guard", "hook", "--client", client, "--event", e.name, "--home", home}, "timeout": e.timeout}
			if fc {
				h["onFailure"] = "block"
			}
			hooks[e.name] = []any{map[string]any{"matcher": "*", "hooks": []any{h}}}
		case "cursor":
			h := map[string]any{"command": line, "timeout": e.timeout}
			if fc {
				h["failClosed"] = true
			}
			hooks[e.name] = []any{h}
		case "codex":
			hooks[e.name] = []any{map[string]any{"hooks": []any{map[string]any{"type": "command", "command": line, "timeout": e.timeout}}}}
		}
	}
	raw, err := json.MarshalIndent(map[string]any{"version": 1, "hooks": hooks}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// install writes a healthy install of client in mode: policy, manifest, client file and one
// logged hook call, so that the event log has a record to verify.
func install(t *testing.T, client, mode, bin string) fixture {
	t.Helper()
	home, cfg := t.TempDir(), t.TempDir()
	home, _ = filepath.EvalSymlinks(home)
	policy, err := os.ReadFile("../../../policies/baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	policy = bytes.Replace(policy, []byte("mode: observe"), []byte("mode: "+mode), 1)
	f := fixture{home: home, file: filepath.Join(cfg, "hooks.json")}
	write(t, filepath.Join(home, "policy.yaml"), policy)
	write(t, f.file, clientFile(t, client, bin, home, mode == "enforce", false))
	manifest := fmt.Sprintf(`{"schema":"secruna.applied/v1","revision":1,"state_home":%q,"installs":[{"client":%q,"scope":"user","mode":%q,"files":[{"path":%q,"format":"json"}]}]}`, home, client, mode, f.file)
	write(t, filepath.Join(home, "state", "applied.json"), []byte(manifest))
	// The seed's maintenance runs after its answer with a 6 ms budget and may append a
	// tamper.detected record when the process exits, which a loaded machine tears. Holding
	// the maintenance lock skips it, so the seed writes only its decision record.
	hold, err := fslock.Acquire(t.Context(), filepath.Join(home, "state", "maintenance.lock"), fslock.Options{Budget: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Release() }()
	seed := exec.CommandContext(t.Context(), bin, "guard", "hook", "--client", "claude-code", "--event", "PreToolUse", "--home", home)
	seed.Stdin = strings.NewReader(`{"session_id":"acme","cwd":"/tmp","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"true"},"tool_use_id":"call-seed"}`)
	if out, err := seed.CombinedOutput(); err != nil {
		t.Fatalf("seed the log: %v: %s", err, out)
	}
	return f
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil { //nolint:gosec // G703: fixture files under the test's temporary directories.
		t.Fatal(err)
	}
}

// logBytes is the content of every daily file of the event log.
func logBytes(t *testing.T, home string) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(home, "events", "*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(files)
	var all strings.Builder
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		all.Write(raw)
	}
	return all.String()
}

// runDoctor runs doctor on home with the checks the caller supplies (3 to 5) reported ok, and
// returns its lines and the guard.error codes it emitted. budget zero is the design's 150 ms.
// timedAttempts is how often runDoctorTimed measures the round trip before a slow one counts (owner decision
// 2026-12-07): one hook start can exceed 150 ms on a loaded CI host although the code did not change.
const timedAttempts = 3

// runDoctorTimed runs the doctor with the design's 150 ms round-trip budget (acceptance criterion 2). When the only
// failing lines are round trips over that budget it measures again, up to timedAttempts times; any other failure,
// and a round trip that is slow in every attempt, is returned as it is.
func runDoctorTimed(t *testing.T, home string) ([]Line, []string) {
	t.Helper()
	var (
		lines   []Line
		emitted []string
	)
	for attempt := 1; attempt <= timedAttempts; attempt++ {
		lines, emitted = runDoctor(t, home, 0)
		if !onlySlowRoundTrips(lines) || attempt == timedAttempts {
			return lines, emitted
		}
		t.Logf("attempt %d: a round trip exceeded the budget; measuring again", attempt)
	}
	return lines, emitted
}

// onlySlowRoundTrips reports whether at least one line failed and every failed line is a round trip over budget.
func onlySlowRoundTrips(lines []Line) bool {
	slow := false
	for _, l := range lines {
		if l.Status != StatusFail {
			continue
		}
		if l.Check != CheckRoundTrip || !strings.Contains(l.Detail, "more than") {
			return false
		}
		slow = true
	}
	return slow
}

func runDoctor(t *testing.T, home string, budget time.Duration, clients ...string) ([]Line, []string) {
	t.Helper()
	var emitted []string
	ok := func(context.Context, Install) Result { return Result{Status: StatusOK, Detail: "fixture"} }
	lines := Run(t.Context(), Options{
		Home: home, Clients: clients, Now: time.Now, RoundTripBudget: budget,
		Version: ok, Managed: ok,
		Policy: func(context.Context) Result { return Result{Status: StatusOK, Detail: "fixture"} },
		Emit:   func(_ context.Context, code string) error { emitted = append(emitted, code); return nil },
	})
	return lines, emitted
}

func statusOf(lines []Line, check string) []Line {
	var out []Line
	for _, l := range lines {
		if l.Check == check {
			out = append(out, l)
		}
	}
	return out
}

// TestDoctorHealthyInstalls: on a healthy install of each client in each mode every check is
// ok, the round trip and the failure path pass, nothing is emitted, and the event log is
// unchanged (acceptance criteria 2 and 3).
func TestDoctorHealthyInstalls(t *testing.T) {
	bin := secrunaBinary(t)
	for _, client := range []string{"claude-code", "cursor", "codex"} {
		for _, mode := range []string{"enforce", "observe"} {
			t.Run(client+"/"+mode, func(t *testing.T) {
				f := install(t, client, mode, bin)
				before := logBytes(t, f.home)
				lines, emitted := runDoctorTimed(t, f.home)
				t.Log("\n" + Render(lines))
				for _, l := range lines {
					if l.Status != StatusOK && (l.Check != CheckBinary || l.Status != StatusWarn) {
						t.Errorf("%s: %s %s: %s", l.Client, l.Check, l.Status, l.Detail)
					}
				}
				for _, check := range []string{CheckBinary, CheckRegistration, CheckRoundTrip, CheckFailurePath, CheckLog} {
					if len(statusOf(lines, check)) == 0 {
						t.Errorf("no %s line", check)
					}
				}
				if Failed(lines) || len(emitted) != 0 {
					t.Errorf("failed=%v emitted=%v", Failed(lines), emitted)
				}
				if after := logBytes(t, f.home); after != before || before == "" {
					t.Errorf("event log changed by doctor (or empty): %d -> %d bytes", len(before), len(after))
				}
				if _, err := os.Stat(filepath.Join(f.home, "state", "selftest")); err == nil {
					if left, _ := os.ReadDir(filepath.Join(f.home, "state", "selftest")); len(left) != 0 {
						t.Errorf("nonce files left behind: %d", len(left))
					}
				}
			})
		}
	}
}

// TestDoctorInjectedDefects: each defect fails its check with a remedy, and doctor emits one
// guard.error doctor.<check> per failing check (acceptance criterion 1).
func TestDoctorInjectedDefects(t *testing.T) {
	bin := secrunaBinary(t)
	wrong := filepath.Join(t.TempDir(), "secruna")
	write(t, wrong, []byte("#!/bin/sh\ncat >/dev/null\nexit 0\n"))
	if err := os.Chmod(wrong, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		defect func(t *testing.T, f fixture)
		failed []string
	}{
		{
			"missing binary", func(t *testing.T, f fixture) { repoint(t, f, bin, filepath.Join(t.TempDir(), "gone", "secruna")) },
			[]string{CheckBinary, CheckFailurePath, CheckRoundTrip},
		},
		{"missing fail-closed key", func(t *testing.T, f fixture) {
			write(t, f.file, clientFile(t, "claude-code", bin, f.home, true, true))
		}, []string{CheckRegistration}},
		{
			"hook answers wrongly", func(t *testing.T, f fixture) { repoint(t, f, bin, wrong) },
			[]string{CheckFailurePath, CheckRoundTrip},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := install(t, "claude-code", "enforce", bin)
			tc.defect(t, f)
			// A wide budget: these cases test the defects, not the latency of a loaded machine.
			lines, emitted := runDoctor(t, f.home, 2*time.Second)
			var failed []string
			for _, l := range lines {
				if l.Status == StatusFail {
					if l.Remedy == "" {
						t.Errorf("%s: fail without a remedy", l.Check)
					}
					if !slices.Contains(failed, l.Check) {
						failed = append(failed, l.Check)
					}
				}
			}
			slices.Sort(failed)
			if diff := cmp.Diff(tc.failed, failed); diff != "" {
				t.Errorf("failing checks (-want +got):\n%s\n%s", diff, Render(lines))
			}
			want := make([]string, 0, len(tc.failed))
			for _, c := range tc.failed {
				want = append(want, "doctor."+c)
			}
			if diff := cmp.Diff(want, emitted); diff != "" {
				t.Errorf("emitted codes (-want +got):\n%s", diff)
			}
			if !Failed(lines) {
				t.Error("Failed = false with a failing check")
			}
		})
	}
}

// repoint replaces the binary path of every registration in the client file.
func repoint(t *testing.T, f fixture, from, to string) {
	t.Helper()
	raw, err := os.ReadFile(f.file)
	if err != nil {
		t.Fatal(err)
	}
	write(t, f.file, bytes.ReplaceAll(raw, []byte(from), []byte(to)))
}

// TestDoctorSlowRoundTripFails: a round trip slower than the budget fails check 6 only.
func TestDoctorSlowRoundTripFails(t *testing.T) {
	f := install(t, "codex", "enforce", secrunaBinary(t))
	lines, emitted := runDoctor(t, f.home, time.Nanosecond)
	if trip := statusOf(lines, CheckRoundTrip); len(trip) != 1 || trip[0].Status != StatusFail || !strings.Contains(trip[0].Detail, "more than") {
		t.Fatalf("round trip lines %+v", trip)
	}
	if diff := cmp.Diff([]string{"doctor.round_trip"}, emitted); diff != "" {
		t.Errorf("emitted codes (-want +got):\n%s", diff)
	}
}

// TestDoctorWithoutInstallFails: no manifest is not healthy (fail closed).
func TestDoctorWithoutInstallFails(t *testing.T) {
	lines, emitted := runDoctor(t, t.TempDir(), 0)
	if !Failed(lines) || len(emitted) == 0 {
		t.Fatalf("no install: failed=%v emitted=%v\n%s", Failed(lines), emitted, Render(lines))
	}
}

func TestDoctorClientSelection(t *testing.T) {
	f := install(t, "claude-code", "observe", secrunaBinary(t))
	for _, tc := range []struct {
		name    string
		clients []string
		missing string
	}{
		{"default", nil, ""},
		{"installed", []string{"claude-code"}, ""},
		{"absent", []string{"codex"}, "codex"},
		{"unknown", []string{"claude"}, "all"},
		{"empty", []string{""}, "all"},
		{"mixed", []string{"claude-code", "codex"}, "codex"},
		{"duplicates", []string{"codex", "codex"}, "codex"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines, emitted := runDoctor(t, f.home, 2*time.Second, tc.clients...)
			wantFailure := tc.missing != ""
			if Failed(lines) != wantFailure {
				t.Errorf("Failed = %v, want %v:\n%s", Failed(lines), wantFailure, Render(lines))
			}
			var failures int
			for _, l := range lines {
				if l.Check == CheckRegistration && l.Status == StatusFail {
					failures++
					if l.Client != tc.missing || l.Remedy == "" {
						t.Errorf("registration failure without expected client/remedy: %+v", l)
					}
				}
			}
			var wantCodes []string
			if wantFailure {
				wantCodes = []string{"doctor.registration"}
				if failures != 1 || !strings.Contains(Render(lines), "remedy:") {
					t.Errorf("want one rendered registration failure with remedy:\n%s", Render(lines))
				}
			}
			if diff := cmp.Diff(wantCodes, emitted); diff != "" {
				t.Errorf("emitted codes (-want +got):\n%s", diff)
			}
			wantTrips := 0
			if len(tc.clients) == 0 || slices.Contains(tc.clients, "claude-code") {
				wantTrips = 1
			}
			if got := len(statusOf(lines, CheckRoundTrip)); got != wantTrips {
				t.Errorf("round trips = %d, want %d", got, wantTrips)
			}
		})
	}
}

func TestDoctorRoundTripUsesFirstMeasurement(t *testing.T) {
	for _, tc := range []struct {
		name   string
		first  time.Duration
		status string
	}{
		{"at budget", 150 * time.Millisecond, StatusOK},
		{"slow then fast", 151 * time.Millisecond, StatusFail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			stamp := time.Unix(0, 0)
			now := func() time.Time {
				calls++
				switch {
				case calls == 3: // first process exit, after nonce creation and process start
					stamp = stamp.Add(tc.first)
				case calls > 3:
					stamp = stamp.Add(time.Millisecond)
				}
				return stamp
			}
			trip, fault := roundTrips(t.Context(), Options{
				Home: t.TempDir(), Now: now, NewNonce: func() string { return "fixture" }, RoundTripBudget: roundTripBudget,
			}, Install{Client: "codex", Mode: "observe"}, map[string]registration{
				"PreToolUse": {argv: []string{"/bin/sh", "-c", "cat >/dev/null"}},
			})
			if trip.Status != tc.status || fault.Status != StatusOK {
				t.Errorf("round trip %+v, failure path %+v", trip, fault)
			}
			if calls != 5 {
				t.Errorf("clock calls = %d, want 5 (nonce, one round trip, one failure path)", calls)
			}
			if tc.status == StatusFail && (trip.Remedy == "" || !strings.Contains(trip.Detail, "151 ms, more than 150 ms")) {
				t.Errorf("missing latency failure/remedy: %+v", trip)
			}
		})
	}
}

// TestOnlySlowRoundTrips: the retry of runDoctorTimed covers only round trips over budget, never another failure.
func TestOnlySlowRoundTrips(t *testing.T) {
	ok := Line{Client: "codex", Check: CheckLog, Result: Result{Status: StatusOK}}
	slow := Line{Client: "codex", Check: CheckRoundTrip, Result: Result{Status: StatusFail, Detail: "PreToolUse: 212 ms, more than 150 ms"}}
	broken := Line{Client: "codex", Check: CheckRoundTrip, Result: Result{Status: StatusFail, Detail: "PreToolUse: no decision"}}
	other := Line{Client: "codex", Check: CheckRegistration, Result: Result{Status: StatusFail, Detail: "missing"}}
	for name, tc := range map[string]struct {
		lines []Line
		want  bool
	}{
		"all ok": {[]Line{ok}, false}, "slow only": {[]Line{ok, slow}, true},
		"broken round trip": {[]Line{slow, broken}, false}, "other failure": {[]Line{slow, other}, false},
	} {
		if got := onlySlowRoundTrips(tc.lines); got != tc.want {
			t.Errorf("%s: got %t, want %t", name, got, tc.want)
		}
	}
}
