// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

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
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/adapters/cursor"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

// TestCorpusForOS keeps fixture paths absolute on Windows, including nested tool
// inputs and Cursor workspace roots, without changing the source payload. On macOS the
// home moves to /Users (the bare home too): /home is an automount point there, and a lookup
// below it would measure the automounter instead of the hook. Linux keeps the fixture paths.
func TestCorpusForOS(t *testing.T) {
	raw := []byte(`{"cwd":"/home/alice/src/acme-app","workspace_roots":["/home/alice/src/acme-app"],"tool_input":{"command":"cat /home/alice/notes.txt","file_path":"/home/alice/src/acme-app/README.md"},"relative":"./README.md"}`)
	original := bytes.Clone(raw)
	for _, goos := range []string{"linux", "darwin", "windows"} {
		t.Run(goos, func(t *testing.T) {
			want := string(original)
			switch goos {
			case "windows":
				want = `{"cwd":"C:/Users/alice/src/acme-app","workspace_roots":["C:/Users/alice/src/acme-app"],"tool_input":{"command":"cat C:/Users/alice/notes.txt","file_path":"C:/Users/alice/src/acme-app/README.md"},"relative":"./README.md"}`
			case "darwin":
				want = `{"cwd":"/Users/alice/src/acme-app","workspace_roots":["/Users/alice/src/acme-app"],"tool_input":{"command":"cat /Users/alice/notes.txt","file_path":"/Users/alice/src/acme-app/README.md"},"relative":"./README.md"}`
			}
			got := corpusForOS(goos, raw)
			if string(got) != want || !json.Valid(got) {
				t.Errorf("payload = %s, want %s", got, want)
			}
			if !bytes.Equal(raw, original) {
				t.Error("source payload changed")
			}
		})
	}
}

func TestLoadCorpusUsesHostPaths(t *testing.T) {
	dir := t.TempDir()
	eventDir := filepath.Join(dir, "claude-code", "PreToolUse")
	if err := os.MkdirAll(eventDir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"cwd":"/home/alice/src/acme-app"}`)
	if err := os.WriteFile(filepath.Join(eventDir, "call.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	groups, err := loadCorpus(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 || len(groups[0].Payloads) != 1 {
		t.Fatalf("groups = %+v, want one payload", groups)
	}
	want := string(raw)
	switch runtime.GOOS {
	case "windows":
		want = `{"cwd":"C:/Users/alice/src/acme-app"}`
	case "darwin":
		want = `{"cwd":"/Users/alice/src/acme-app"}`
	}
	if got := string(groups[0].Payloads[0]); got != want {
		t.Fatalf("loaded payload = %s, want %s", got, want)
	}
}

// TestCorpusForOSBareHome: on macOS a home named as a whole operand (an MCP server started
// in the home) moves with the rest of the payload; a longer name that only starts like the
// home stays as written.
func TestCorpusForOSBareHome(t *testing.T) {
	raw := []byte(`{"command":"npx -y @acme/files-mcp /home/alice","other":"/home/alicea/x"}`)
	want := `{"command":"npx -y @acme/files-mcp /Users/alice","other":"/home/alicea/x"}`
	if got := string(corpusForOS("darwin", raw)); got != want {
		t.Errorf("payload = %s, want %s", got, want)
	}
	if got := string(corpusForOS("linux", raw)); got != string(raw) {
		t.Errorf("linux payload = %s, want it unchanged", got)
	}
}

// TestLoadCorpus: a directory name is a name and not a pattern, files of other types are left
// out, and a corpus that would leave an event unmeasured is refused instead of shortened.
func TestLoadCorpus(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []group // nil: loadCorpus refuses the corpus
	}{
		{
			"name order, other files left out",
			map[string]string{
				"README.md":                     "x",
				"cursor/README.md":              "x",
				"cursor/preToolUse/2.json":      `{"n":2}`,
				"cursor/preToolUse/1.json":      `{"n":1}`,
				"cursor/preToolUse/README.md":   "x",
				"claude-code/PreToolUse/1.json": `{"n":3}`,
			},
			[]group{
				{Client: "claude-code", Event: "PreToolUse", Payloads: [][]byte{[]byte(`{"n":3}`)}},
				{Client: "cursor", Event: "preToolUse", Payloads: [][]byte{[]byte(`{"n":1}`), []byte(`{"n":2}`)}},
			},
		},
		{
			"pattern characters in names",
			map[string]string{"cursor/pre[Tool]Use/1.json": `{}`, "cursor/pre[/1.json": `{}`},
			[]group{
				{Client: "cursor", Event: "pre[", Payloads: [][]byte{[]byte(`{}`)}},
				{Client: "cursor", Event: "pre[Tool]Use", Payloads: [][]byte{[]byte(`{}`)}},
			},
		},
		{"event without a payload", map[string]string{"cursor/preToolUse/1.json": `{}`, "cursor/stop/1.jsonl": `{}`}, nil},
		{"directory named like a payload", map[string]string{"cursor/preToolUse/1.json/x": `{}`}, nil},
		{"payload above the limit", map[string]string{"cursor/preToolUse/1.json": strings.Repeat(" ", maxPayloadBytes+1)}, nil},
	} {
		dir := filepath.Join(t.TempDir(), "corpus[1]")

		for name, content := range tc.files {
			path := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}

			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		got, err := loadCorpus(dir)
		if (err != nil) != (tc.want == nil) {
			t.Errorf("%s: error %v, want a refusal: %v", tc.name, err, tc.want == nil)
			continue
		}

		if diff := cmp.Diff(tc.want, got); err == nil && diff != "" {
			t.Errorf("%s (-want +got):\n%s", tc.name, diff)
		}
	}

	if _, err := loadCorpus(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Error("an absent corpus was accepted")
	}
}

// fakeHook is an injected spawner with fixed durations: no process and no clock.
type fakeHook struct {
	seen     map[string]bool // homes that have had their first call
	payloads []map[string]any
	cursor   []string // event order of the Cursor calls

	failWarm    bool   // every call after the first of a home fails closed (exit 2)
	failCommand string // a payload with this command fails closed

	delay float64 // milliseconds added to every call after the first of a home
}

func (f *fakeHook) spawn(_ context.Context, home, client, event string, payload []byte) (sample, error) {
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil {
		return sample{}, err
	}

	f.payloads = append(f.payloads, m)
	if client == "cursor" {
		f.cursor = append(f.cursor, event)
	}

	if !f.seen[home] {
		f.seen[home] = true

		return sample{MS: 40, RSSKiB: 9000}, nil // the first call of a home compiles the policy
	}

	if f.failWarm {
		return sample{MS: 1, RSSKiB: 7000, Exit: 2}, nil
	}

	ms := map[string]float64{"PreToolUse": 10, "preToolUse": 4, "beforeShellExecution": 6}[event] + f.delay

	exit := 0
	if input, _ := m["tool_input"].(map[string]any); f.failCommand != "" && input["command"] == f.failCommand {
		exit = 2
	}

	rss := int64(7000)
	if event == "preToolUse" {
		rss = 8000
	}

	return sample{MS: ms, RSSKiB: rss, Exit: exit, Stderr: []byte(stepLine(ms / 13))}, nil
}

func stepLine(each float64) string {
	parts := make([]string, 0, 13)
	for n := range 13 {
		parts = append(parts, fmt.Sprintf("%q:%g", fmt.Sprintf("step_%02d_ms", n), each))
	}

	return "{" + strings.Join(parts, ",") + "}\n"
}

func fakeConfig(f *fakeHook) latencyConfig {
	homes := 0

	return latencyConfig{
		Runs: 10, Warmup: 2, MissRuns: 3, Steps: true,
		Groups: []group{
			{Client: "claude-code", Event: "PreToolUse", Payloads: [][]byte{
				[]byte(`{"tool_name":"Bash","tool_input":{"command":"ls"},"tool_use_id":"t1"}`),
				[]byte(`{"tool_name":"Bash","tool_input":{"command":"pwd"},"tool_use_id":"t2"}`),
			}},
			{Client: "cursor", Event: "beforeShellExecution", Payloads: [][]byte{
				[]byte(`{"conversation_id":"c1","generation_id":"g1","command":"ls","cwd":"/w"}`),
			}},
		},
		NewHome:  func() (string, error) { homes++; return fmt.Sprintf("/home-%d", homes), nil },
		Ready:    func(string) error { return nil },
		Spawn:    f.spawn,
		Overhead: func(context.Context) (sample, error) { return sample{MS: 1, RSSKiB: 5000}, nil },
	}
}

// TestMeasureReportsEveryFigure: per process, per call, cache miss, overhead, RSS and steps.
func TestMeasureReportsEveryFigure(t *testing.T) {
	t.Parallel()

	f := &fakeHook{seen: map[string]bool{}}

	rep, err := measure(t.Context(), fakeConfig(f))
	if err != nil {
		t.Fatal(err)
	}

	want := []processRow{
		{Client: "claude-code", Event: "PreToolUse", stats: stats{N: 10, P50: 10, P95: 10, P99: 10, Max: 10}, PeakRSSKiB: 7000},
		{Client: "cursor", Event: "beforeShellExecution", stats: stats{N: 10, P50: 6, P95: 6, P99: 6, Max: 6}, PeakRSSKiB: 7000},
	}
	if diff := cmp.Diff(want, rep.PerProcess, cmp.AllowUnexported(processRow{})); diff != "" {
		t.Errorf("per process (-want +got):\n%s", diff)
	}

	// Acceptance 5: the per-call p95 of Cursor is the sum of the two processes of one call.
	// Its peak RSS is the larger of the two processes, here the preToolUse one.
	wantCall := []callRow{{Client: "cursor", Event: "beforeShellExecution", stats: stats{N: 10, P50: 10, P95: 10, P99: 10, Max: 10}, PeakRSSKiB: 8000}}
	if diff := cmp.Diff(wantCall, rep.PerCall, cmp.AllowUnexported(callRow{})); diff != "" {
		t.Errorf("per call (-want +got):\n%s", diff)
	}

	if rep.CacheMiss != (stats{N: 3, P50: 40, P95: 40, P99: 40, Max: 40}) {
		t.Errorf("cache miss = %+v, want three samples of 40 ms", rep.CacheMiss)
	}

	if rep.HarnessOverhead.N != 10 || rep.HarnessOverhead.P95 != 1 {
		t.Errorf("harness overhead = %+v", rep.HarnessOverhead)
	}

	if rep.PeakRSSKiB != 9000 {
		t.Errorf("peak RSS = %d KiB, want 9000 (the cache-miss call)", rep.PeakRSSKiB)
	}

	// What the harness measures for an empty process, not for a hook.
	if rep.HarnessRSSKiB != 5000 {
		t.Errorf("harness RSS = %d KiB, want 5000 (the empty process)", rep.HarnessRSSKiB)
	}

	if len(rep.Steps) != 13 {
		t.Errorf("steps = %d rows, want 13", len(rep.Steps))
	}
}

// TestMeasureMakesEveryCallUnique: repeated payloads carry fresh call ids, so the hook's
// duplicate fast path never answers a measured run; the Cursor pair shares one call.
func TestMeasureMakesEveryCallUnique(t *testing.T) {
	t.Parallel()

	f := &fakeHook{seen: map[string]bool{}}
	if _, err := measure(t.Context(), fakeConfig(f)); err != nil {
		t.Fatal(err)
	}

	ids := map[string]int{}

	for _, p := range f.payloads {
		if id, ok := p["tool_use_id"].(string); ok && p["hook_event_name"] == nil {
			ids[id]++
		}
	}

	for id, n := range ids {
		if n > 1 {
			t.Errorf("tool_use_id %q sent %d times", id, n)
		}
	}

	// Cursor's specific events carry no tool_use_id: the hook de-duplicates them by
	// generation_id and input, so every specific payload must carry a fresh generation_id.
	generations := map[string]int{}

	for _, p := range f.payloads {
		if id, ok := p["generation_id"].(string); ok && p["hook_event_name"] == nil {
			generations[id]++
		}
	}

	if len(generations) == 0 {
		t.Error("no Cursor specific event was sent")
	}

	for id, n := range generations {
		if n > 1 {
			t.Errorf("generation_id %q sent %d times", id, n)
		}
	}

	var pairs int

	for i := 1; i < len(f.payloads); i++ {
		pre, specific := f.payloads[i-1], f.payloads[i]
		if pre["hook_event_name"] != "preToolUse" {
			continue
		}

		pairs++

		if pre["generation_id"] != specific["generation_id"] || pre["conversation_id"] != specific["conversation_id"] || pre["tool_name"] != "Shell" {
			t.Errorf("pair does not describe one call: %v / %v", pre, specific)
		}
	}

	if pairs == 0 {
		t.Error("no Cursor pair was replayed")
	}
}

// TestCursorPairIsOneCallForTheHook: the preToolUse payload built for a corpus payload gets the
// call key of the specific event, so the second process of a pair replays the decision of the
// first as it does in the client. Another key would measure two full evaluations instead.
func TestCursorPairIsOneCallForTheHook(t *testing.T) {
	t.Parallel()

	groups, err := loadCorpus("../../testdata/fixtures/hook-payloads")
	if err != nil {
		t.Fatal(err)
	}

	key := func(event string, payload []byte) (string, error) {
		p, err := cursor.Decode(event, bytes.NewReader(payload))
		if err != nil {
			return "", err
		}

		a, err := p.Action(action.Env{
			OS: "linux", Home: "/home/alice", Mode: "interactive", ModeSource: "default",
			Time: &schema.ActionTime{Local: "2026-11-22T14:31:05", Weekday: "sun"},
		})
		if err != nil {
			return "", err
		}

		return cursor.CallKey(p, a), nil
	}

	same := map[string]int{}

	for _, g := range groups {
		if g.Client != "cursor" || g.Event == "preToolUse" {
			continue
		}

		for i, payload := range g.Payloads {
			specific := unique(payload, i+1)

			want, err := key(g.Event, specific)
			if err != nil {
				continue // refused by design: the hook fails closed on it and the pair counts as failed
			}

			got, err := key("preToolUse", cursorPair(specific, g.Event))
			if err != nil || want == "" || got != want {
				t.Errorf("%s payload %d: preToolUse key %q (%v), specific key %q", g.Event, i+1, got, err, want)
				continue
			}

			same[g.Event]++
		}
	}

	for _, event := range []string{"beforeShellExecution", "beforeMCPExecution", "beforeReadFile"} {
		if same[event] < 20 {
			t.Errorf("%s: only %d pairs compared", event, same[event])
		}
	}
}

// TestMeasureFailsClosed: a home that is not pre-compiled, a spawn error or steps that are
// absent stop the measurement instead of reporting figures.
func TestMeasureFailsClosed(t *testing.T) {
	t.Parallel()

	for name, mutate := range map[string]func(*latencyConfig){
		"not pre-compiled": func(c *latencyConfig) { c.Ready = func(string) error { return errors.New("no cache") } },
		"spawn error": func(c *latencyConfig) {
			c.Spawn = func(context.Context, string, string, string, []byte) (sample, error) {
				return sample{}, errors.New("boom")
			}
		},
		"no steps": func(c *latencyConfig) {
			c.Spawn = func(context.Context, string, string, string, []byte) (sample, error) {
				return sample{MS: 1, RSSKiB: 1}, nil
			}
		},
		"no groups": func(c *latencyConfig) { c.Groups = nil },
		// A hook that fails closed on every call once the cache exists (policy.invalid, an
		// internal error) is fast; its figures must not be reported as latency.
		"every warm call fails closed": func(c *latencyConfig) {
			f := &fakeHook{seen: map[string]bool{}, failWarm: true}
			c.Spawn, c.Steps = f.spawn, false // only the failed answers may stop the run
		},
		"a cache-miss call fails closed": func(c *latencyConfig) {
			spawn := c.Spawn
			c.Spawn = func(ctx context.Context, home, client, event string, payload []byte) (sample, error) {
				s, err := spawn(ctx, home, client, event, payload)
				if home == "/home-1" {
					s.Exit = 2
				}

				return s, err
			}
		},
		"a cache-miss home is not compiled": func(c *latencyConfig) {
			c.Ready = func(home string) error {
				if home == "/home-2" {
					return errors.New("no cache")
				}

				return nil
			}
		},
	} {
		c := fakeConfig(&fakeHook{seen: map[string]bool{}})
		mutate(&c)

		if _, err := measure(t.Context(), c); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// TestMeasureCountsFailedClosedAnswers: an answer that is not the pipeline's (any exit other
// than 0) is counted per row, so that compare can refuse a run with more of them.
func TestMeasureCountsFailedClosedAnswers(t *testing.T) {
	t.Parallel()

	f := &fakeHook{seen: map[string]bool{}, failCommand: "pwd"}

	rep, err := measure(t.Context(), fakeConfig(f))
	if err != nil {
		t.Fatal(err)
	}

	// Measured rounds 2 to 11 alternate ls and pwd: five pwd calls.
	got := map[string]int{}
	for _, r := range rep.PerProcess {
		got[r.Client+"/"+r.Event] = r.FailedClosed
	}

	want := map[string]int{"claude-code/PreToolUse": 5, "cursor/beforeShellExecution": 0}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("failed closed per row (-want +got):\n%s", diff)
	}
}

// TestMeasureStepsMissing: a hook that fails closed writes no step line by design and is
// already counted in failed_closed; steps_missing counts only answered processes without one.
func TestMeasureStepsMissing(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		mutate  func(*sample)
		missing int
	}{
		{"failed closed without a line", func(s *sample) { s.Exit, s.Stderr = 2, []byte("internal error, failing closed\n") }, 0},
		{"answered without a line", func(s *sample) { s.Stderr = nil }, 5},
	} {
		c := fakeConfig(&fakeHook{seen: map[string]bool{}, failCommand: "pwd"})
		spawn := c.Spawn
		c.Spawn = func(ctx context.Context, home, client, event string, payload []byte) (sample, error) {
			s, err := spawn(ctx, home, client, event, payload)
			if s.Exit != 0 { // the five measured pwd calls
				s.Exit = 0
				tc.mutate(&s)
			}

			return s, err
		}

		rep, err := measure(t.Context(), c)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}

		// 20 measured processes, five of them mutated.
		if rep.StepsMissing != tc.missing || rep.Steps[0].N != 15 {
			t.Errorf("%s: steps_missing %d, %d step lines; want %d and 15", tc.name, rep.StepsMissing, rep.Steps[0].N, tc.missing)
		}
	}
}

// TestMeasureReportsProgress: one call per finished round, warm-up included, without the
// round that compiles the cache.
func TestMeasureReportsProgress(t *testing.T) {
	t.Parallel()

	var got []string

	c := fakeConfig(&fakeHook{seen: map[string]bool{}})
	c.Runs, c.Warmup = 2, 1
	c.Progress = func(done, total int) { got = append(got, fmt.Sprintf("%d/%d", done, total)) }

	if _, err := measure(t.Context(), c); err != nil {
		t.Fatal(err)
	}

	if diff := cmp.Diff([]string{"1/3", "2/3", "3/3"}, got); diff != "" {
		t.Errorf("progress (-want +got):\n%s", diff)
	}
}

// TestProgressLines: a long run prints about twenty lines, always including the last round.
func TestProgressLines(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer

	report := progressTo(&out)
	for done := 1; done <= 520; done++ {
		report(done, 520)
	}

	if n := strings.Count(out.String(), "\n"); n != 20 || !strings.HasSuffix(out.String(), "520/520 rounds\n") {
		t.Errorf("%d progress lines:\n%s", n, out.String())
	}
}

// TestLatencyRefusesBadTimeout: a timeout that the hook's own watchdog could reach, or an
// unbounded one, is a usage error.
func TestLatencyRefusesBadTimeout(t *testing.T) {
	t.Parallel()

	for _, v := range []string{"0", "-5s", "2s", "11m", "x"} {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"latency", "--binary", "secruna", "--corpus", t.TempDir(), "--timeout", v}, &stdout, &stderr); code != exitUsage {
			t.Errorf("--timeout %s: exit %d, want %d", v, code, exitUsage)
		}
	}
}

// TestHookSpawnerUsesTheTimeout: the configured timeout, not the default, kills a hung hook.
// It is not parallel: a child forked while the script is open for writing would keep it busy.
func TestHookSpawnerUsesTheTimeout(t *testing.T) {
	name, script := "hang", "#!/bin/sh\nexec sleep 60\n"
	if runtime.GOOS == "windows" {
		name, script = "hang.bat", "@ping -n 60 127.0.0.1 >nul\r\n"
	}

	bin := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	_, err := hookSpawner(bin, 150*time.Millisecond)(t.Context(), t.TempDir(), "cursor", "preToolUse", []byte(`{}`))
	if err == nil || !strings.Contains(err.Error(), "within 150ms") {
		t.Errorf("err = %v, want the 150ms timeout", err)
	}
}

// TestHelperProcess is not a test: it is the child of TestTimeCommandKillsHungProcess and TestHookEndClasses.
func TestHelperProcess(t *testing.T) {
	t.Parallel()

	switch os.Getenv("BENCHHOOK_HELPER") {
	case "hang":
	case "kill":
		if p, err := os.FindProcess(os.Getpid()); err == nil {
			_ = p.Kill()
		}
	case "crash":
		_, _ = os.Stderr.WriteString("panic: test\n\ngoroutine 1 [running]:\n")
		os.Exit(2)
	default:
		return
	}

	time.Sleep(time.Minute)
	os.Exit(0)
}

// TestTimeCommandKillsHungProcess: a hook that hangs is killed at the spawn timeout and the
// sample is refused, instead of blocking the harness until the job's timeout.
func TestTimeCommandKillsHungProcess(t *testing.T) {
	t.Parallel()

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)

	go func() {
		_, err := timeCommand(t.Context(), 200*time.Millisecond, func(ctx context.Context) *exec.Cmd {
			cmd := exec.CommandContext(ctx, self, "-test.run=^TestHelperProcess$")
			cmd.Env = append(os.Environ(), "BENCHHOOK_HELPER=hang")

			return cmd
		})
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Error("a hung process gave a sample")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the hung process was not killed at the spawn timeout")
	}
}

// TestRSSUnit pins the unit of ru_maxrss: KiB on Linux, bytes on macOS. A wrong division
// would report a 36 MiB hook as 36 KiB, and the 40 MiB gate could never fail.
func TestRSSUnit(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		goos   string
		maxrss int64
		want   int64
	}{
		{"linux", 36 * 1024, 36 * 1024},
		{"darwin", 36 * 1024 * 1024, 36 * 1024},
		{"freebsd", 36 * 1024, 36 * 1024},
	} {
		if got := rssKiB(tc.goos, tc.maxrss); got != tc.want {
			t.Errorf("rssKiB(%s, %d) = %d KiB, want %d", tc.goos, tc.maxrss, got, tc.want)
		}
	}
}

func TestSummarizeNearestRank(t *testing.T) {
	t.Parallel()

	ms := make([]float64, 0, 100)
	for i := 100; i >= 1; i-- {
		ms = append(ms, float64(i))
	}

	if got := summarize(ms); got != (stats{N: 100, P50: 50, P95: 95, P99: 99, Max: 100}) {
		t.Errorf("summarize = %+v", got)
	}

	if got := summarize(nil); got != (stats{}) {
		t.Errorf("summarize(nil) = %+v, want zero", got)
	}
}

func gateReport(p95, callP95 float64, rss int64) report {
	return report{
		Schema: reportSchema, GOOS: "linux", GOARCH: "amd64", Runs: 500, Warmup: 20, Policy: benchPolicy,
		PerProcess: []processRow{{Client: "claude-code", Event: "PreToolUse", stats: stats{N: 500, P95: p95}}},
		PerCall:    []callRow{{Client: "cursor", Event: "beforeShellExecution", stats: stats{N: 500, P95: callP95}}},
		PeakRSSKiB: rss,
	}
}

// TestCompareRefusesIncomparableReports: a baseline from another platform, run length or
// policy, or a run where more calls failed closed than in the baseline, fails the gate.
func TestCompareRefusesIncomparableReports(t *testing.T) {
	t.Parallel()

	base := gateReport(10, 20, 8000)

	for name, mutate := range map[string]func(*report){
		"schema":                      func(r *report) { r.Schema = "secruna.bench.latency/v0" },
		"goos":                        func(r *report) { r.GOOS = "darwin" },
		"goarch":                      func(r *report) { r.GOARCH = "arm64" },
		"runs":                        func(r *report) { r.Runs = 2 },
		"warmup":                      func(r *report) { r.Warmup = 1 },
		"policy":                      func(r *report) { r.Policy = "gen-policy --rules 10 --scopes 1 --mcp-servers 1" },
		"n of a row":                  func(r *report) { r.PerProcess[0].N = 2 },
		"more failed closed":          func(r *report) { r.PerProcess[0].FailedClosed = 1 },
		"more failed closed per call": func(r *report) { r.PerCall[0].FailedClosed = 1 },
	} {
		cur := gateReport(10, 20, 8000)
		mutate(&cur)

		if violations := compareReports(base, cur, 20, 40*1024); len(violations) == 0 {
			t.Errorf("%s differs: the gate passed", name)
		}
	}

	if violations := compareReports(gateReport(10, 20, 8000), gateReport(10, 20, 8000), 20, 40*1024); len(violations) != 0 {
		t.Errorf("equal reports: %v", violations)
	}
}

// TestCompareGate: the CI gate of NFR-0.5 and §2.4 (more than 20 % slower, or 40 MiB RSS, fails).
func TestCompareGate(t *testing.T) {
	t.Parallel()

	base := gateReport(10, 20, 8000)

	// A client or event that the baseline does not know has no limit, so it must not pass.
	newProcess, newCall := gateReport(10, 20, 8000), gateReport(10, 20, 8000)
	newProcess.PerProcess = append(newProcess.PerProcess, processRow{Client: "codex", Event: "PreToolUse", stats: stats{N: 500, P95: 10}})
	newCall.PerCall = append(newCall.PerCall, callRow{Client: "cursor", Event: "beforeReadFile", stats: stats{N: 500, P95: 20}})

	for _, tc := range []struct {
		name    string
		base    report
		current report
		pass    bool
	}{
		{"unchanged", base, gateReport(10, 20, 8000), true},
		{"19 % slower", base, gateReport(11.9, 23.8, 8000), true},
		{"30 ms sleep", base, gateReport(40, 80, 8000), false},
		{"per call 30 % slower", base, gateReport(10, 26, 8000), false},
		{"40 MiB", base, gateReport(10, 20, 40*1024), false},
		{"RSS not measured", base, gateReport(10, 20, 0), false},
		{"group missing", base, report{PerCall: base.PerCall, PeakRSSKiB: 8000}, false},
		{"group unmeasured", base, gateReport(0, 20, 8000), false},
		{"process group without baseline", base, newProcess, false},
		{"call group without baseline", base, newCall, false},
		{"empty baseline", report{}, gateReport(10, 20, 8000), false},
		{"baseline without samples", gateReport(0, 0, 8000), gateReport(10, 20, 8000), false},
	} {
		violations := compareReports(tc.base, tc.current, 20, 40*1024)
		if pass := len(violations) == 0; pass != tc.pass {
			t.Errorf("%s: pass = %v, want %v (%v)", tc.name, pass, tc.pass, violations)
		}
	}
}

// TestGateFailsOnSlowerHook: a hook that takes 30 ms longer fails the gate in every row of the
// measured report, per process and per call, and the same hook measured again passes.
func TestGateFailsOnSlowerHook(t *testing.T) {
	t.Parallel()

	measured := func(delay float64) report {
		rep, err := measure(t.Context(), fakeConfig(&fakeHook{seen: map[string]bool{}, delay: delay}))
		if err != nil {
			t.Fatal(err)
		}

		return rep
	}

	base := measured(0)
	if violations := compareReports(base, measured(0), 20, 40*1024); len(violations) != 0 {
		t.Errorf("the same hook fails: %v", violations)
	}

	violations := compareReports(base, measured(30), 20, 40*1024)
	if want := len(base.PerProcess) + len(base.PerCall); len(violations) != want {
		t.Errorf("a 30 ms slower hook: %d violations, want one per row (%d): %v", len(violations), want, violations)
	}
}

func TestCompareCommandFailsClosedOnMissingFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	current := filepath.Join(dir, "latency.json")

	raw, err := json.Marshal(gateReport(10, 20, 8000))
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(current, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"compare", "--baseline", filepath.Join(dir, "absent.json"), "--current", current}, &stdout, &stderr); code == exitOK {
		t.Fatalf("absent baseline: exit 0")
	}

	if code := run([]string{"compare", "--baseline", current, "--current", current}, &stdout, &stderr); code != exitOK {
		t.Fatalf("equal reports: exit %d, stderr %q", code, stderr.String())
	}
}

// TestLatencyEndToEnd is the perf test of guard-runtime §22 row "Latency budget": it builds
// the hook with the benchsteps tag and measures every corpus client and event for real. It
// asserts that every figure was measured, not its value (the gate compares values in CI).
func TestLatencyEndToEnd(t *testing.T) {
	t.Parallel()

	bin := buildBench(t)
	out := filepath.Join(t.TempDir(), "latency.json")

	var stdout, stderr bytes.Buffer

	args := []string{"latency", "--binary", bin, "--runs", "2", "--warmup", "1", "--corpus", "../../testdata/fixtures/hook-payloads", "--out", out, "--steps"}
	if code := run(args, &stdout, &stderr); code != exitOK {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}

	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}

	var rep report
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}

	if len(rep.PerProcess) != 6 || len(rep.PerCall) != 3 || rep.CacheMiss.N == 0 || rep.HarnessOverhead.N == 0 || len(rep.Steps) != 13 {
		t.Fatalf("incomplete report: %s", raw)
	}

	// Windows has no ru_maxrss: the report says 0 (not measured) and compare fails on it.
	// Elsewhere a Go process takes more than 1 MiB, so a KiB/byte mix-up shows here.
	rssMeasured := runtime.GOOS != "windows"
	if rssMeasured && rep.PeakRSSKiB < 1024 {
		t.Errorf("peak RSS %d KiB is below 1 MiB: wrong unit or not measured", rep.PeakRSSKiB)
	}

	for _, row := range rep.PerProcess {
		if row.N != 2 || row.P95 <= 0 || (rssMeasured && row.PeakRSSKiB < 1024) {
			t.Errorf("unmeasured %s/%s: %+v", row.Client, row.Event, row)
		}

		// The two measured payloads of each group are answered by the policy, not by a failure.
		if row.FailedClosed != 0 {
			t.Errorf("%s/%s: %d calls failed closed", row.Client, row.Event, row.FailedClosed)
		}
	}

	for _, row := range rep.PerCall {
		if row.Client != "cursor" || row.N != 2 || row.P95 <= 0 || (rssMeasured && row.PeakRSSKiB < 1024) {
			t.Errorf("unmeasured per call %+v", row)
		}
	}

	// Every answered process wrote its step line.
	if rep.StepsMissing != 0 {
		t.Errorf("steps_missing = %d, want 0", rep.StepsMissing)
	}

	if !strings.Contains(stderr.String(), "3/3 rounds") {
		t.Errorf("no progress on standard error: %q", stderr.String())
	}

	if !strings.Contains(stdout.String(), "step_12") {
		t.Errorf("--steps printed no step table: %q", stdout.String())
	}
}

// buildBench builds the secruna binary with step timings into a temporary directory.
func buildBench(t *testing.T) string {
	t.Helper()

	bin := filepath.Join(t.TempDir(), "secruna")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}

	// `go test` puts the go command of its own toolchain first on PATH, on every platform.
	build := exec.CommandContext(t.Context(), "go", "build", "-tags=benchsteps", "-o", bin, "../../cmd/secruna")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}

	return bin
}

// TestLatencyEnrolled: with --enrolled the real hook spawns secruna sync on the measured path. The negative
// control enrols a home for a binary that does not exist: the hook answers, but its spawn fails, and the check
// that latency runs after the first call of a home refuses it.
func TestLatencyEnrolled(t *testing.T) {
	t.Parallel()

	bin := buildBench(t)

	var stdout, stderr bytes.Buffer

	args := []string{"latency", "--binary", bin, "--runs", "1", "--warmup", "0", "--miss-runs", "1", "--corpus", "../../testdata/fixtures/hook-payloads", "--out", filepath.Join(t.TempDir(), "latency.json"), "--enrolled"}
	if code := run(args, &stdout, &stderr); code != exitOK {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}

	groups, err := loadCorpus("../../testdata/fixtures/hook-payloads")
	if err != nil {
		t.Fatal(err)
	}

	pol, err := genPolicy(200, 20, 50)
	if err != nil {
		t.Fatal(err)
	}

	home, err := newHome(t.TempDir(), 1, pol)
	if err != nil {
		t.Fatal(err)
	}

	if err := enrol(home, filepath.Join(t.TempDir(), "absent")); err != nil {
		t.Fatal(err)
	}

	first := groups[0]

	s, err := hookSpawner(bin, spawnTimeout)(t.Context(), home, first.Client, first.Event, first.Payloads[0])
	if err != nil || s.failedClosed() {
		t.Fatalf("hook: %+v, %v", s, err)
	}

	if err := homeReady(home, false); err != nil {
		t.Errorf("not enrolled: %v, want ready (the policy is compiled)", err)
	}

	if err := homeReady(home, true); err == nil {
		t.Error("a home whose sync could not be started counts as enrolled")
	}
}

// TestHomeReady: a home is measured only when its policy is compiled and, when enrolled, a sync was spawned
// (state/sync.spawn) and did not fail to start (state/sync.spawn_failed).
func TestHomeReady(t *testing.T) {
	t.Parallel()

	const compiled, spawned, failed = "state/compiled/index.json", "state/sync.spawn", "state/sync.spawn_failed"

	for _, tc := range []struct {
		name     string
		files    []string
		enrolled bool
		ready    bool
	}{
		{name: "empty home"},
		{name: "compiled", files: []string{compiled}, ready: true},
		{name: "enrolled, compiled and spawned", files: []string{compiled, spawned}, enrolled: true, ready: true},
		{name: "enrolled, no spawn", files: []string{compiled}, enrolled: true},
		{name: "enrolled, the spawn failed", files: []string{compiled, spawned, failed}, enrolled: true},
		{name: "enrolled, not compiled", files: []string{spawned}, enrolled: true},
	} {
		home := t.TempDir()

		for _, name := range tc.files {
			path := filepath.Join(home, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}

			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}

		if err := homeReady(home, tc.enrolled); (err == nil) != tc.ready {
			t.Errorf("%s: %v, want ready = %t", tc.name, err, tc.ready)
		}
	}
}
