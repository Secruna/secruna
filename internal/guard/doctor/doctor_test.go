// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

// buildBinary builds pkg into a temporary directory of the test as a program named secruna, the name a Guard
// registration must have. tools/go is a POSIX shell script: the Windows job of platforms.yml puts the toolchain of
// go.mod on PATH instead, and Windows starts only a file with the suffix .exe. The path has forward slashes, which
// Windows accepts, so that it is the same text inside the JSON of a client file.
func buildBinary(t *testing.T, pkg string) string {
	t.Helper()
	bin, goTool := filepath.Join(t.TempDir(), "secruna"), "../../../tools/go"
	if runtime.GOOS == "windows" {
		bin, goTool = bin+".exe", "go"
	}
	out, err := exec.CommandContext(t.Context(), goTool, "build", "-ldflags=-X main.version=0.0.0-test", "-o", bin, pkg).CombinedOutput()
	if err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	return filepath.ToSlash(bin)
}

// secrunaBinary builds cmd/secruna into a temporary directory of the test.
func secrunaBinary(t *testing.T) string {
	t.Helper()
	return buildBinary(t, "../../../cmd/secruna")
}

// silentHook builds a hook that reads its payload and answers nothing with exit code 0.
func silentHook(t *testing.T) string {
	t.Helper()
	return buildBinary(t, "./testdata/silenthook")
}

// partialDenyHook builds a hook that denies without the other fields of a blocked answer. It is a Go program, not a
// shell script, so that the case also runs on Windows.
func partialDenyHook(t *testing.T) string {
	t.Helper()
	src := filepath.Join(t.TempDir(), "main.go")
	write(t, src, []byte(`package main

import (
	"io"
	"os"
)

func main() {
	_, _ = io.Copy(io.Discard, os.Stdin)
	_, _ = os.Stdout.WriteString("{\"hookSpecificOutput\":{\"permissionDecision\":\"deny\"}}\n")
}
`))
	return buildBinary(t, src)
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
		if runtime.GOOS == "windows" && client == "cursor" {
			line = "& " + line
		}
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

// seedAttempts is how often install builds a fresh install when its seed hook call fails. The seed is the first
// call in a new state directory, so it compiles the policy with a cold cache; on a loaded CI host that can pass
// the hook's 2000 ms local deadline, which fails closed in enforce and logs nothing in observe.
const seedAttempts = 3

// install writes a healthy install of client in mode: policy, manifest, client file and one
// logged hook call, so that the event log has a record to verify. A seed that fails or logs
// nothing is retried in a fresh state directory, so no record of a failed seed is kept.
func install(t *testing.T, client, mode, bin string) fixture {
	t.Helper()
	var err error
	for attempt := 1; attempt <= seedAttempts; attempt++ {
		var f fixture
		if f, err = installOnce(t, client, mode, bin); err == nil {
			return f
		}
		t.Logf("attempt %d: %v", attempt, err)
	}
	t.Fatalf("seed the log: %v", err)
	return fixture{}
}

// privateDir is a state directory the hook accepts: t.TempDir is readable by others under
// the usual umask, and the hook refuses that (guard-runtime §2.1 rule 5).
func privateDir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func installOnce(t *testing.T, client, mode, bin string) (fixture, error) {
	t.Helper()
	home, cfg := privateDir(t), t.TempDir()
	home, _ = filepath.EvalSymlinks(home)
	home = filepath.ToSlash(home) // the same text in the command lines, the client file and the manifest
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
	// The directory must be absolute on the test's own system: "/tmp" is not on Windows.
	seed.Stdin = strings.NewReader(`{"session_id":"acme","cwd":"` + filepath.ToSlash(cfg) + `","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"true"},"tool_use_id":"call-seed"}`)
	if out, err := seed.CombinedOutput(); err != nil {
		return f, fmt.Errorf("%w: %s", err, out)
	}
	if logBytes(t, home) == "" {
		return f, errors.New("the seed hook call logged no record")
	}
	return f, nil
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

// timedAttempts is how often runDoctorTimed measures the round trip before a slow one counts (owner decision
// 2026-12-07): one hook start can exceed 150 ms on a loaded CI host although the code did not change.
const timedAttempts = 3

// The wait before a slow round trip is measured again. Attempts made back to back all fall into the same burst of
// load, so a retry first waits until a program that computes about as long as a hook start gets a processor promptly
// quietStarts times in a row. A program that does nothing cannot show the load: the scheduler runs it at once on a
// host where a hook takes three times the budget. The wait changes neither the budget nor the number of attempts: a
// hook that is slow on a quiet host fails every attempt, and a host that never becomes quiet is measured as it is.
const (
	quietStarts = 5
	quietPause  = 50 * time.Millisecond // between two starts, so that the row covers about half a second
	quietLimit  = 4 * time.Minute       // for all waits of one test together
)

// unhindered reports whether a program that ran for wall and used the processor for busy waited at most as long as it
// ran. It compares the program with itself, so it does not depend on the speed of the machine.
func unhindered(wall, busy time.Duration) bool { return busy > 0 && wall <= 2*busy }

// awaitQuiet reports whether quietStarts starts in a row were prompt before quietLimit passed. start runs the program
// once and reports whether it was prompt; elapsed is the time spent waiting so far.
func awaitQuiet(start func() bool, pause func(time.Duration), elapsed func() time.Duration) bool {
	row := 0
	for elapsed() < quietLimit {
		if start() {
			row++
		} else {
			row = 0
		}
		if row == quietStarts {
			return true
		}
		pause(quietPause)
	}
	return false
}

// settle waits for a quiet host with testdata/silenthook as the probe, adds the wait to spent and logs how it ended.
func settle(t *testing.T, probe string, spent *time.Duration) {
	t.Helper()
	began, before := time.Now(), *spent
	quiet := awaitQuiet(func() bool {
		cmd := exec.CommandContext(t.Context(), probe, "work")
		start := time.Now()
		if err := cmd.Run(); err != nil {
			t.Fatalf("start %s: %v", probe, err)
		}
		return unhindered(time.Since(start), cmd.ProcessState.UserTime()+cmd.ProcessState.SystemTime())
	}, time.Sleep, func() time.Duration { return before + time.Since(began) })
	waited := time.Since(began)
	*spent = before + waited
	t.Logf("waited %s for a quiet host: quiet = %t", waited.Round(time.Millisecond), quiet)
}

// runDoctorTimed runs the doctor with the design's 150 ms round-trip budget (acceptance criterion 2). When the only
// failing lines are round trips over that budget it waits for a quiet host and measures again, up to timedAttempts
// times; any other failure, and a round trip that is slow in every attempt, is returned as it is.
func runDoctorTimed(t *testing.T, home string) ([]Line, []string) {
	t.Helper()
	var spent time.Duration
	return measureTimed(t, func() ([]Line, []string) { return runDoctor(t, home, 0) }, func() { settle(t, silentHook(t), &spent) })
}

// runDoctorProbed is runDoctorTimed with a probe that is built already and a wait shared by several cases.
func runDoctorProbed(t *testing.T, home, probe string, spent *time.Duration) ([]Line, []string) {
	t.Helper()
	return measureTimed(t, func() ([]Line, []string) { return runDoctor(t, home, 0) }, func() { settle(t, probe, spent) })
}

// measureTimed is the retry of runDoctorTimed over run, with settle before each retry.
func measureTimed(t *testing.T, run func() ([]Line, []string), settle func()) ([]Line, []string) {
	t.Helper()
	lines, emitted := run()
	for attempt := 1; attempt < timedAttempts && onlySlowRoundTrips(lines); attempt++ {
		t.Logf("attempt %d: a round trip exceeded the budget; measuring again", attempt)
		settle()
		lines, emitted = run()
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

// runDoctor runs doctor on home with the checks the caller supplies (3 to 5) reported ok, and
// returns its lines and the guard.error codes it emitted. budget zero is the design's 150 ms.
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
//
// Doctor measures one round trip per event against the design's 150 ms. A loaded test machine
// can stretch one process run past it, so only that exact outcome (every failure a round trip
// over 150 ms) is retried, in a fresh install, at most three times; a hook that answers
// wrongly, or is slow on every run, still fails.
func TestDoctorHealthyInstalls(t *testing.T) {
	bin, probe := secrunaBinary(t), silentHook(t)
	var spent time.Duration // waiting for a quiet host, all cases together
	for _, client := range []string{"claude-code", "cursor", "codex"} {
		for _, mode := range []string{"enforce", "observe"} {
			t.Run(client+"/"+mode, func(t *testing.T) {
				f := install(t, client, mode, bin)
				before := logBytes(t, f.home)
				lines, emitted := runDoctorProbed(t, f.home, probe, &spent)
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
	wrong, partialDeny := silentHook(t), partialDenyHook(t)
	for _, tc := range []struct {
		name   string
		defect func(t *testing.T, f fixture)
		failed []string
	}{
		{
			"missing binary", func(t *testing.T, f fixture) {
				repoint(t, f, bin, filepath.ToSlash(filepath.Join(t.TempDir(), "gone", "secruna")))
			},
			[]string{CheckBinary, CheckFailurePath, CheckRoundTrip},
		},
		{"missing fail-closed key", func(t *testing.T, f fixture) {
			write(t, f.file, clientFile(t, "claude-code", bin, f.home, true, true))
		}, []string{CheckRegistration}},
		{
			"hook answers wrongly", func(t *testing.T, f fixture) { repoint(t, f, bin, wrong) },
			[]string{CheckFailurePath, CheckRoundTrip},
		},
		{
			"hook omits blocked fields", func(t *testing.T, f fixture) { repoint(t, f, bin, partialDeny) },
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
	if !bytes.Contains(raw, []byte(from)) {
		t.Fatalf("no registration names %s", from)
	}
	write(t, f.file, bytes.ReplaceAll(raw, []byte(from), []byte(to)))
}

// TestDoctorShellReadsAnotherPath: the binary path is in double quotes and holds a "$", which the
// client's shell expands. The words of the line look right, but the client starts another path.
func TestDoctorShellReadsAnotherPath(t *testing.T) {
	bin := secrunaBinary(t)
	raw, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(t.TempDir(), "a$acme", "secruna")
	write(t, moved, raw)
	if err := os.Chmod(moved, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, quote string
		want        []string
	}{
		{"single quotes keep the path", "'", nil},
		{"double quotes expand it", `\"`, []string{"doctor.failure_path", "doctor.registration", "doctor.round_trip"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := install(t, "codex", "enforce", bin)
			repoint(t, f, "'"+bin+"'", tc.quote+moved+tc.quote)
			lines, emitted := runDoctor(t, f.home, 2*time.Second)
			if diff := cmp.Diff(tc.want, emitted); diff != "" {
				t.Errorf("emitted codes (-want +got):\n%s\n%s", diff, Render(lines))
			}
		})
	}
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
	silent := silentHook(t)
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
			}, Install{Client: "codex", Mode: "observe"}, map[string][]registration{
				"PreToolUse": {{argv: []string{silent}}},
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
			if tc.status == StatusOK && trip.Detail != "1 events, slowest 150 ms" {
				t.Errorf("round trip detail %q, want the measured time", trip.Detail)
			}
		})
	}
}

// TestMeasureTimed: a slow round trip is measured at most timedAttempts times, with one settle before each retry and
// none before the first attempt. One that is slow every time stays a failure, and no other failure is retried.
func TestMeasureTimed(t *testing.T) {
	line := func(status, detail string) []Line {
		return []Line{{Client: "cursor", Check: CheckRoundTrip, Result: Result{Status: status, Detail: detail}}}
	}
	ok, slow, broken := line(StatusOK, "4 events"), line(StatusFail, "preToolUse: 521 ms, more than 150 ms"), line(StatusFail, "preToolUse: wrong answer")
	for _, tc := range []struct {
		name  string
		runs  [][]Line
		want  []Line
		trace string
	}{
		{"fast", [][]Line{ok}, ok, "run"},
		{"slow once", [][]Line{slow, ok}, ok, "run settle run"},
		{"always slow", [][]Line{slow, slow, slow}, slow, "run settle run settle run"},
		{"broken", [][]Line{broken}, broken, "run"},
		{"slow then broken", [][]Line{slow, broken}, broken, "run settle run"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var trace []string
			got, _ := measureTimed(t, func() ([]Line, []string) {
				trace = append(trace, "run")
				next := tc.runs[0]
				tc.runs = tc.runs[1:]
				return next, nil
			}, func() { trace = append(trace, "settle") })
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("lines (-want +got):\n%s", diff)
			}
			if got := strings.Join(trace, " "); got != tc.trace {
				t.Errorf("order %q, want %q", got, tc.trace)
			}
		})
	}
}

// TestAwaitQuiet: only quietStarts prompt starts in a row count as quiet, and a host that never becomes quiet ends
// the wait at quietLimit instead of holding the test. The clock is synthetic.
func TestAwaitQuiet(t *testing.T) {
	for _, tc := range []struct {
		name   string
		slow   func(n int) bool // whether start n, from 1, is slow
		quiet  bool
		starts int // 0: not checked
	}{
		{"quiet", func(int) bool { return false }, true, quietStarts},
		{"a slow start begins the count again", func(n int) bool { return n == quietStarts }, true, 2 * quietStarts},
		{"never quiet", func(int) bool { return true }, false, 0},
		{"every other start slow", func(n int) bool { return n%2 == 0 }, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var clock time.Duration
			starts := 0
			quiet := awaitQuiet(func() bool {
				starts++
				clock += time.Millisecond
				return !tc.slow(starts)
			}, func(d time.Duration) { clock += d }, func() time.Duration { return clock })
			if quiet != tc.quiet || (tc.starts != 0 && starts != tc.starts) {
				t.Errorf("quiet = %t after %d starts, want %t after %d", quiet, starts, tc.quiet, tc.starts)
			}
			if clock > quietLimit+time.Second {
				t.Errorf("waited %s, limit %s", clock, quietLimit)
			}
		})
	}
}

// TestUnhindered: a start is prompt only when the program had a processor for at least half of its wall time, however
// short that time is. A processor time that reads as zero proves nothing and is not prompt.
func TestUnhindered(t *testing.T) {
	for _, tc := range []struct {
		name       string
		wall, busy time.Duration
		want       bool
	}{
		{"free processor", 54 * time.Millisecond, 45 * time.Millisecond, true},
		{"at the limit", 90 * time.Millisecond, 45 * time.Millisecond, true},
		{"waited longer than it ran", 91 * time.Millisecond, 45 * time.Millisecond, false},
		{"fast machine under load", 18 * time.Millisecond, 6 * time.Millisecond, false},
		{"no processor time read", time.Millisecond, 0, false},
	} {
		if got := unhindered(tc.wall, tc.busy); got != tc.want {
			t.Errorf("%s: unhindered(%s, %s) = %t, want %t", tc.name, tc.wall, tc.busy, got, tc.want)
		}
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

// TestDoctorRegistrationMultipleAndClientFailClosed verifies that check 2 inspects every Guard
// registration per event (never letting a later valid entry mask an earlier stale one), rejects
// duplicate Guard registrations, and accepts only each client's own fail-closed key.
func TestDoctorRegistrationMultipleAndClientFailClosed(t *testing.T) {
	bin := secrunaBinary(t)
	home := privateDir(t)
	home, _ = filepath.EvalSymlinks(home)

	mutateHooks := func(t *testing.T, client string, fn func(hooks map[string][]any)) Install {
		t.Helper()
		raw := clientFile(t, client, bin, home, true, false)
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		rawHooks, ok := doc["hooks"].(map[string]any)
		if !ok {
			t.Fatal("missing hooks map")
		}
		hooks := make(map[string][]any, len(rawHooks))
		for k, v := range rawHooks {
			hooks[k] = v.([]any)
		}
		fn(hooks)
		doc["hooks"] = hooks
		out, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(t.TempDir(), "hooks.json")
		write(t, file, out)
		return Install{Client: client, Mode: "enforce", Scope: "user", StateHome: home, Files: []string{file}}
	}

	t.Run("stale registration before valid registration", func(t *testing.T) {
		in := mutateHooks(t, "claude-code", func(hooks map[string][]any) {
			stale := map[string]any{
				"matcher": "*",
				"hooks": []any{map[string]any{
					"type": "command", "command": bin,
					"args":    []string{"guard", "hook", "--client", "claude-code", "--event", "PreToolUse", "--home", home},
					"timeout": 120,
				}},
			}
			hooks["PreToolUse"] = append([]any{stale}, hooks["PreToolUse"]...)
		})
		_, res := readRegistrations(in)
		if res.Status != StatusFail || !strings.Contains(res.Detail, "fail-closed key is missing") {
			t.Fatalf("readRegistrations = %+v, want fail for missing fail-closed key on stale entry", res)
		}
	})

	t.Run("duplicate valid registrations", func(t *testing.T) {
		in := mutateHooks(t, "claude-code", func(hooks map[string][]any) {
			hooks["PreToolUse"] = append(hooks["PreToolUse"], hooks["PreToolUse"][0])
		})
		_, res := readRegistrations(in)
		if res.Status != StatusFail || !strings.Contains(res.Detail, "duplicate Guard registrations") {
			t.Fatalf("readRegistrations = %+v, want fail for duplicate registrations", res)
		}
	})

	t.Run("registration for an event the compiler does not write", func(t *testing.T) {
		in := mutateHooks(t, "claude-code", func(hooks map[string][]any) { hooks["Stop"] = hooks["PostToolUse"] })
		_, res := readRegistrations(in)
		if res.Status != StatusFail || !strings.Contains(res.Detail, "unexpected Guard registration") || res.Remedy == "" {
			t.Fatalf("readRegistrations = %+v, want fail with a remedy for the extra registration", res)
		}
		if strings.Contains(res.Detail, "Stop") {
			t.Errorf("detail repeats an event name of the client file: %q", res.Detail)
		}
	})

	t.Run("oversized client file is not assessed", func(t *testing.T) {
		in := mutateHooks(t, "codex", func(map[string][]any) {})
		raw, err := os.ReadFile(in.Files[0])
		if err != nil {
			t.Fatal(err)
		}
		write(t, in.Files[0], append(raw, bytes.Repeat([]byte(" "), maxManifest)...))
		if regs, res := readRegistrations(in); len(regs) != 0 || res.Status != StatusFail || !strings.Contains(res.Detail, "unreadable") {
			t.Fatalf("readRegistrations = %v %+v, want an unreadable file", regs, res)
		}
	})

	t.Run("claude-code rejects cursor failClosed key", func(t *testing.T) {
		in := mutateHooks(t, "claude-code", func(hooks map[string][]any) {
			entry := hooks["PreToolUse"][0].(map[string]any)
			h := entry["hooks"].([]any)[0].(map[string]any)
			delete(h, "onFailure")
			h["failClosed"] = true
		})
		_, res := readRegistrations(in)
		if res.Status != StatusFail || !strings.Contains(res.Detail, "fail-closed key is missing") {
			t.Fatalf("readRegistrations = %+v, want fail when claude-code uses failClosed instead of onFailure", res)
		}
	})

	t.Run("cursor rejects claude-code onFailure key", func(t *testing.T) {
		in := mutateHooks(t, "cursor", func(hooks map[string][]any) {
			h := hooks["preToolUse"][0].(map[string]any)
			delete(h, "failClosed")
			h["onFailure"] = "block"
		})
		_, res := readRegistrations(in)
		if res.Status != StatusFail || !strings.Contains(res.Detail, "fail-closed key is missing") {
			t.Fatalf("readRegistrations = %+v, want fail when cursor uses onFailure instead of failClosed", res)
		}
	})

	t.Run("duplicate entry with missing binary fails checkBinary", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing", "secruna")
		in := mutateHooks(t, "codex", func(hooks map[string][]any) {
			stale := map[string]any{"hooks": []any{map[string]any{
				"type": "command", "command": "'" + missing + "' guard hook --client codex --event PreToolUse --home '" + home + "'", "timeout": 120,
			}}}
			hooks["PreToolUse"] = append([]any{stale}, hooks["PreToolUse"]...)
		})
		regs, _ := readRegistrations(in)
		if res := checkBinary(t.Context(), regs); res.Status != StatusFail {
			t.Fatalf("checkBinary = %+v, want fail for missing binary on duplicate entry", res)
		}
	})
}

// TestDoctorNpmShimWarning verifies SEC-130's shim check: a native binary reports ok, while a
// shebang script, a .js file and a binary under node_modules each produce a warning with remedy.
func TestDoctorNpmShimWarning(t *testing.T) {
	bin := secrunaBinary(t)
	rawBin, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	copyBin := func(t *testing.T, dst string) string {
		t.Helper()
		write(t, dst, rawBin)
		if err := os.Chmod(dst, 0o700); err != nil {
			t.Fatal(err)
		}
		return dst
	}

	t.Run("native binary is ok", func(t *testing.T) {
		res := checkBinary(t.Context(), map[string][]registration{"PreToolUse": {{argv: []string{bin}}}})
		if res.Status != StatusOK {
			t.Fatalf("native binary checkBinary = %+v, want ok", res)
		}
	})

	t.Run("shebang script warns in full doctor run", func(t *testing.T) {
		script := filepath.Join(t.TempDir(), "secruna")
		write(t, script, []byte("#!/bin/sh\nexec '"+bin+"' \"$@\"\n"))
		if err := os.Chmod(script, 0o700); err != nil {
			t.Fatal(err)
		}
		f := install(t, "codex", "observe", bin)
		repoint(t, f, bin, script)
		lines, emitted := runDoctor(t, f.home, 2*time.Second)
		got := statusOf(lines, CheckBinary)
		if len(got) != 1 || got[0].Status != StatusWarn || got[0].Remedy == "" {
			t.Fatalf("shebang script binary check = %+v, want warn with remedy", got)
		}
		if Failed(lines) || len(emitted) != 0 {
			t.Fatalf("warn should not fail doctor: failed=%v emitted=%v\n%s", Failed(lines), emitted, Render(lines))
		}
	})

	t.Run(".js path warns", func(t *testing.T) {
		jsBin := copyBin(t, filepath.Join(t.TempDir(), "secruna.js"))
		res := checkBinary(t.Context(), map[string][]registration{"PreToolUse": {{argv: []string{jsBin}}}})
		if res.Status != StatusWarn || res.Remedy == "" {
			t.Fatalf(".js binary checkBinary = %+v, want warn with remedy", res)
		}
	})

	t.Run("node_modules path warns", func(t *testing.T) {
		nmBin := copyBin(t, filepath.Join(t.TempDir(), "node_modules", "secruna", "secruna"))
		res := checkBinary(t.Context(), map[string][]registration{"PreToolUse": {{argv: []string{nmBin}}}})
		if res.Status != StatusWarn || res.Remedy == "" {
			t.Fatalf("node_modules binary checkBinary = %+v, want warn with remedy", res)
		}
	})
}

// TestShimRecognisesOnlyNativeBinaries: a file that does not start like an ELF, Mach-O or PE
// binary counts as a shim, whatever its name; so does one that cannot be read.
func TestShimRecognisesOnlyNativeBinaries(t *testing.T) {
	for _, tc := range []struct {
		name, head string
		want       bool
	}{
		{"elf", "\x7fELF\x02\x01", false},
		{"mach-o 64-bit", "\xcf\xfa\xed\xfe\x0c", false},
		{"mach-o universal", "\xca\xfe\xba\xbe\x00", false},
		{"pe", "MZ\x90\x00", false},
		{"shebang script", "#!/bin/sh\n", true},
		{"batch launcher", "@ECHO off\r\n", true},
		{"javascript", "'use strict'\n", true},
		{"empty", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "secruna")
			write(t, file, []byte(tc.head))
			if got := shim(file); got != tc.want {
				t.Errorf("shim = %v, want %v", got, tc.want)
			}
		})
	}
	if !shim(filepath.Join(t.TempDir(), "missing")) {
		t.Error("a missing file is not a shim")
	}
}

// TestExpectedEventsMatchCompiler: the registrations check 2 expects are exactly those the
// compiler writes, read from its golden files, so that the two cannot drift apart unseen.
func TestExpectedEventsMatchCompiler(t *testing.T) {
	const golden = "../compile/testdata/"
	for _, tc := range []struct{ client, mode, file string }{
		{"claude-code", "enforce", "claude-code/user/settings.after-enforce.json"},
		{"claude-code", "observe", "claude-code/user/settings.after-observe.json"},
		{"cursor", "enforce", "cursor/user/hooks.json"},
		{"cursor", "observe", "cursor/user/hooks.observe.json"},
		{"codex", "enforce", "codex/user/hooks.json"},
	} {
		t.Run(tc.client+"/"+tc.mode, func(t *testing.T) {
			regs, res := readRegistrations(Install{Client: tc.client, Mode: tc.mode, Files: []string{golden + tc.file}})
			if res.Status != StatusOK {
				t.Fatalf("registrations of the compiler's output: %+v", res)
			}
			got := map[string]expected{}
			for name, list := range regs {
				got[name] = expected{name, list[0].timeout, list[0].failClosed}
			}
			want := map[string]expected{}
			for _, e := range expectedEvents(tc.client) {
				e.failClosed = e.failClosed && tc.mode == "enforce"
				want[e.event] = e
			}
			if diff := cmp.Diff(want, got, cmp.AllowUnexported(expected{})); diff != "" {
				t.Errorf("expected registrations differ from the compiler (-expected +compiled):\n%s", diff)
			}
		})
	}
}

// damaged returns raw, raw cut off at up to 200 evenly spaced bytes and raw without each of
// these bytes; for a short raw that is every byte.
func damaged(raw []byte) [][]byte {
	out := [][]byte{raw}
	for i := 0; i < len(raw); i += 1 + len(raw)/200 {
		out = append(out, raw[:i], slices.Concat(raw[:i], raw[i+1:]))
	}
	return out
}

// TestRegistrationsDamagedFile: whatever a client file holds, check 2 is ok only when each
// expected event has one registration with an absolute path, the timeout and the fail-closed
// key, and no other event has one.
func TestRegistrationsDamagedFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hooks.json")
	check := func(client string, raw []byte) {
		t.Helper()
		write(t, file, raw)
		regs, res := readRegistrations(Install{Client: client, Mode: "enforce", Files: []string{file}})
		if res.Status != StatusOK {
			if res.Status != StatusFail || res.Remedy == "" {
				t.Fatalf("%s: neither ok nor fail with a remedy: %+v\n%s", client, res, raw)
			}
			return
		}
		want := expectedEvents(client)
		if len(regs) != len(want) {
			t.Fatalf("%s: ok with %d events, want %d\n%s", client, len(regs), len(want), raw)
		}
		for _, e := range want {
			list := regs[e.event]
			if len(list) != 1 || !filepath.IsAbs(list[0].argv[0]) || list[0].timeout != e.timeout || e.failClosed && !list[0].failClosed {
				t.Fatalf("%s: ok with %s registrations %+v\n%s", client, e.event, list, raw)
			}
		}
	}
	clients := []string{"claude-code", "cursor", "codex"}
	for i, file := range []string{"claude-code/user/settings.after-enforce.json", "cursor/user/hooks.json", "codex/user/hooks.json"} {
		raw, err := os.ReadFile("../compile/testdata/" + file)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range damaged(raw) {
			check(clients[i], d)
		}
	}
	for _, raw := range []string{
		`{"hooks":{"PreToolUse":[{"hooks":[{"command":"secruna guard hook --client claude-code"}]}]}}`,
		`{"hooks":{"preToolUse":[null]}}`,
	} {
		for _, client := range clients {
			for _, d := range damaged([]byte(raw)) {
				check(client, d)
			}
		}
	}
}

// TestInstallsDamagedManifest: an unreadable manifest yields no install, and a manifest that is
// not JSON is never accepted.
func TestInstallsDamagedManifest(t *testing.T) {
	home := privateDir(t)
	for _, raw := range []string{
		`{"state_home":"/s","installs":[{"client":"cursor","surface":"cli","mode":"enforce","files":[{"path":"/c","format":"json"},{"path":"/r","format":"text"}]}]}`,
		`{"installs":[{}]}`,
		`{"installs":null}`,
		`[`,
	} {
		for _, d := range damaged([]byte(raw)) {
			write(t, filepath.Join(home, "state", "applied.json"), d)
			installs, err := readInstalls(home)
			if err != nil && len(installs) != 0 {
				t.Fatalf("%d installs with error %v\n%s", len(installs), err, d)
			}
			if err == nil && !json.Valid(d) {
				t.Fatalf("a manifest that is not JSON was accepted\n%s", d)
			}
		}
	}
}

// TestDeniedShape verifies that denied() requires the exact §4 blocked output shape for each
// client and event, rejecting missing fields, extra fields and trailing output.
func TestDeniedShape(t *testing.T) {
	msg := "Secruna Guard: BLOCKED — Protected Guard state (rule builtin/guard-state). Do not retry."
	for _, tc := range []struct {
		name, client, event, stdout string
		want                        bool
	}{
		{"claude-code valid", "claude-code", "PreToolUse", `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"` + msg + `"}}` + "\n", true},
		{"codex valid", "codex", "PreToolUse", `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"` + msg + `"}}` + "\n", true},
		{"claude-code missing hookEventName", "claude-code", "PreToolUse", `{"hookSpecificOutput":{"permissionDecision":"deny","permissionDecisionReason":"` + msg + `"}}`, false},
		{"claude-code wrong hookEventName", "claude-code", "PreToolUse", `{"hookSpecificOutput":{"hookEventName":"PostToolUse","permissionDecision":"deny","permissionDecisionReason":"` + msg + `"}}`, false},
		{"claude-code missing reason", "claude-code", "PreToolUse", `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny"}}`, false},
		{"claude-code empty reason", "claude-code", "PreToolUse", `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":""}}`, false},
		{"claude-code non-blocked reason", "claude-code", "PreToolUse", `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"denied"}}`, false},
		{"claude-code extra inner field", "claude-code", "PreToolUse", `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"` + msg + `","updatedInput":{}}}`, false},
		{"claude-code extra top field", "claude-code", "PreToolUse", `{"extra":1,"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"` + msg + `"}}`, false},
		{"claude-code trailing output", "claude-code", "PreToolUse", `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"` + msg + `"}} trailing`, false},
		{"cursor preToolUse valid", "cursor", "preToolUse", `{"permission":"deny","user_message":"` + msg + `","agent_message":"` + msg + `"}` + "\n", true},
		{"cursor beforeShellExecution valid", "cursor", "beforeShellExecution", `{"permission":"deny","user_message":"` + msg + `","agent_message":"` + msg + `"}` + "\n", true},
		{"cursor beforeMCPExecution valid", "cursor", "beforeMCPExecution", `{"permission":"deny","user_message":"` + msg + `","agent_message":"` + msg + `"}` + "\n", true},
		{"cursor preToolUse missing agent_message", "cursor", "preToolUse", `{"permission":"deny","user_message":"` + msg + `"}`, false},
		{"cursor preToolUse missing user_message", "cursor", "preToolUse", `{"permission":"deny","agent_message":"` + msg + `"}`, false},
		{"cursor beforeReadFile valid", "cursor", "beforeReadFile", `{"permission":"deny","user_message":"` + msg + `"}` + "\n", true},
		{"cursor beforeReadFile forbids agent_message", "cursor", "beforeReadFile", `{"permission":"deny","user_message":"` + msg + `","agent_message":"` + msg + `"}`, false},
		{"cursor extra field", "cursor", "beforeReadFile", `{"permission":"deny","user_message":"` + msg + `","extra":true}`, false},
		{"cursor trailing output", "cursor", "beforeReadFile", `{"permission":"deny","user_message":"` + msg + `"}{}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := denied(tc.client, tc.event, tc.stdout); got != tc.want {
				t.Errorf("denied(%q, %q, %q) = %v, want %v", tc.client, tc.event, tc.stdout, got, tc.want)
			}
		})
	}
}

// TestDoctorCheckLog verifies check 8 for an empty log (fail closed with a fresh-install
// remedy), a healthy log, a contended events/.lock and a tampered log.
func TestDoctorCheckLog(t *testing.T) {
	t.Run("empty log fails closed with fresh-install remedy", func(t *testing.T) {
		res := checkLog(t.Context(), t.TempDir())
		if res.Status != StatusFail || !strings.Contains(res.Detail, "no records yet") || !strings.Contains(res.Remedy, "guard apply") {
			t.Fatalf("empty log checkLog = %+v, want fail with empty-log detail and apply remedy", res)
		}
	})

	bin := secrunaBinary(t)
	f := install(t, "codex", "observe", bin)

	t.Run("intact log passes", func(t *testing.T) {
		res := checkLog(t.Context(), f.home)
		if res.Status != StatusOK {
			t.Fatalf("intact log checkLog = %+v, want ok", res)
		}
	})

	t.Run("contended events/.lock fails within 50 ms", func(t *testing.T) {
		lock, err := fslock.Acquire(t.Context(), filepath.Join(f.home, "events", ".lock"), fslock.Options{Budget: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lock.Release() }()
		res := checkLog(t.Context(), f.home)
		if res.Status != StatusFail || !strings.Contains(res.Detail, "50 ms") || res.Remedy == "" {
			t.Fatalf("locked checkLog = %+v, want fail with 50 ms lock message and remedy", res)
		}
	})

	t.Run("tampered log fails with verify remedy", func(t *testing.T) {
		files, err := filepath.Glob(filepath.Join(f.home, "events", "*.jsonl"))
		if err != nil || len(files) != 1 {
			t.Fatalf("log files: %v %v", files, err)
		}
		write(t, files[0], []byte("not-json\n"))
		res := checkLog(t.Context(), f.home)
		if res.Status != StatusFail || !strings.Contains(res.Remedy, "keep the log for analysis") {
			t.Fatalf("tampered checkLog = %+v, want fail with analysis remedy", res)
		}
	})
}
