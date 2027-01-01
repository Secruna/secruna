// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// Limits of the harness's inputs.
const (
	maxPayloadBytes = 8 << 20 // the hook's own input cap (guard-runtime §2.2 step 2)
	maxCorpusFiles  = 10000
	maxReportBytes  = 4 << 20
	maxRuns         = 100000
	spawnTimeout    = 10 * time.Second // the hook's watchdog is 2 s; a process still running is killed
	minSpawnTimeout = 3 * time.Second  // latency --timeout: above the watchdog, so that it answers first
	maxSpawnTimeout = 10 * time.Minute
	reportSchema    = "secruna.bench.latency/v1"
	benchPolicy     = "gen-policy --rules 200 --scopes 20 --mcp-servers 50"
)

// sample is one measured process: wall time from Start to Wait, ru_maxrss, exit code and stderr.
// The hook delivers every answer of its pipeline with exit 0 and fails closed with exit 2
// (guard-runtime §4 general rule 3, §9.1); the benchmark policy is in enforce mode, so no
// failure fails open with exit 0.
type sample struct {
	MS     float64
	RSSKiB int64
	Exit   int
	Stderr []byte
}

// failedClosed reports whether s is not an answer of the hook's pipeline.
func (s sample) failedClosed() bool { return s.Exit != 0 }

// spawner runs one hook process for client and event against home with payload on stdin.
type spawner func(ctx context.Context, home, client, event string, payload []byte) (sample, error)

// group is the corpus of one client and event.
type group struct {
	Client, Event string
	Payloads      [][]byte
}

// latencyConfig is everything measure needs; the clock and the processes are injected.
type latencyConfig struct {
	Runs, Warmup, MissRuns int
	Steps                  bool
	Groups                 []group
	NewHome                func() (string, error)                // a fresh state directory with the policy
	Ready                  func(home string) error               // the first call of home did what is measured (homeReady)
	Spawn                  spawner                               // one hook process
	Overhead               func(context.Context) (sample, error) // one /usr/bin/true
	Progress               func(done, total int)                 // after each round, warm-up included; nil: none
}

// stats are nearest-rank percentiles in milliseconds; N == 0 means not measured.
type stats struct {
	N   int     `json:"n"`
	P50 float64 `json:"p50_ms"`
	P95 float64 `json:"p95_ms"`
	P99 float64 `json:"p99_ms"`
	Max float64 `json:"max_ms"`
}

// processRow is the per-hook-process figure of one client and event (NFR-3.1). FailedClosed
// counts the measured calls that the hook did not answer with its pipeline: some corpus
// payloads are refused by design, and compare fails when the count rises.
type processRow struct {
	Client string `json:"client"`
	Event  string `json:"event"`
	stats
	PeakRSSKiB   int64 `json:"peak_rss_kib"`
	FailedClosed int   `json:"failed_closed"`
}

// callRow is the per-tool-call figure: the sum of the two processes of one call (§20.1 item 4).
// PeakRSSKiB is the larger of the two processes; they run one after the other. FailedClosed
// counts the calls where either process failed closed.
type callRow struct {
	Client string `json:"client"`
	Event  string `json:"event"`
	stats
	PeakRSSKiB   int64 `json:"peak_rss_kib"`
	FailedClosed int   `json:"failed_closed"`
}

// report is bench/latency.json. It carries no time stamp and no path.
type report struct {
	Schema          string       `json:"schema"`
	GOOS            string       `json:"goos"`
	GOARCH          string       `json:"goarch"`
	Runs            int          `json:"runs"`
	Warmup          int          `json:"warmup"`
	Policy          string       `json:"policy"`
	PerProcess      []processRow `json:"per_process"`
	PerCall         []callRow    `json:"per_call"`
	CacheMiss       stats        `json:"cache_miss"`
	HarnessOverhead stats        `json:"harness_overhead"`
	PeakRSSKiB      int64        `json:"peak_rss_kib"`
	HarnessRSSKiB   int64        `json:"harness_rss_kib"` // peak RSS of the empty process
	Steps           []stepRow    `json:"steps,omitempty"`
	StepsMissing    int          `json:"steps_missing,omitempty"` // answered measured processes without a step line
}

// measure runs the benchmark of guard-runtime §20.1 items 3 and 4: cache misses on fresh
// homes, then on one pre-compiled home a warm-up and runs rounds over every group, each round
// sending the next payload of the group round-robin; Cursor shell, MCP and read payloads are
// also replayed as a pair. Every call gets fresh call ids so that the duplicate fast path never
// answers a measured run. Any spawn error, a home that is not Ready after its first
// call, a cache-miss call that fails closed, or a group whose measured calls all fail closed
// stops the measurement: the figures of a failing hook are not its latency.
func measure(ctx context.Context, cfg latencyConfig) (report, error) {
	rep := report{Schema: reportSchema, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Runs: cfg.Runs, Warmup: cfg.Warmup}
	if len(cfg.Groups) == 0 {
		return rep, errors.New("the corpus has no payloads")
	}

	n := 0
	call := func(home, client, event string, payload []byte) (sample, error) {
		s, err := cfg.Spawn(ctx, home, client, event, payload)
		if err != nil {
			return s, fmt.Errorf("%s %s: %w", client, event, err)
		}

		rep.PeakRSSKiB = max(rep.PeakRSSKiB, s.RSSKiB)

		return s, nil
	}

	first := cfg.Groups[0]

	var miss []float64

	for range cfg.MissRuns {
		home, err := cfg.NewHome()
		if err != nil {
			return rep, err
		}

		n++

		s, err := call(home, first.Client, first.Event, unique(first.Payloads[0], n))
		if err != nil {
			return rep, err
		}

		if s.failedClosed() {
			return rep, fmt.Errorf("%s %s: a cache-miss call failed closed (exit %d)", first.Client, first.Event, s.Exit)
		}

		if err := cfg.Ready(home); err != nil {
			return rep, fmt.Errorf("a cache-miss home is not ready after its call: %w", err)
		}

		miss = append(miss, s.MS)
	}

	home, err := cfg.NewHome()
	if err != nil {
		return rep, err
	}

	perProcess := make([][]float64, len(cfg.Groups))
	rss, callRSS := make([]int64, len(cfg.Groups)), make([]int64, len(cfg.Groups))
	failed, callFailed := make([]int, len(cfg.Groups)), make([]int, len(cfg.Groups))
	perCall := map[int][]float64{}

	var steps [][stepCount]float64

	for round := -1; round < cfg.Warmup+cfg.Runs; round++ { // round -1 compiles the cache
		for g, grp := range cfg.Groups {
			measured := round >= cfg.Warmup
			payload := grp.Payloads[max(round, 0)%len(grp.Payloads)]

			n++

			s, err := call(home, grp.Client, grp.Event, unique(payload, n))
			if err != nil {
				return rep, err
			}

			if round == -1 && g == 0 {
				if err := cfg.Ready(home); err != nil {
					return rep, fmt.Errorf("the home is not ready after the first call: %w", err)
				}
			}

			if !measured {
				continue
			}

			perProcess[g], rss[g] = append(perProcess[g], s.MS), max(rss[g], s.RSSKiB)
			if s.failedClosed() {
				failed[g]++
			}

			// A hook that fails closed replaces its answer and drops the timings with it: it
			// writes no step line by design and is counted in failed_closed instead.
			if cfg.Steps && !s.failedClosed() {
				if line, err := parseSteps(s.Stderr); err == nil {
					steps = append(steps, line)
				} else {
					rep.StepsMissing++
				}
			}

			// The Cursor events replayed as preToolUse + the specific event (decision W5-42).
			if grp.Client != "cursor" || !slices.Contains([]string{"beforeShellExecution", "beforeMCPExecution", "beforeReadFile"}, grp.Event) {
				continue
			}

			n++
			specific := unique(payload, n)

			first, err := call(home, "cursor", "preToolUse", cursorPair(specific, grp.Event))
			if err != nil {
				return rep, err
			}

			second, err := call(home, "cursor", grp.Event, specific)
			if err != nil {
				return rep, err
			}

			perCall[g], callRSS[g] = append(perCall[g], first.MS+second.MS), max(callRSS[g], first.RSSKiB, second.RSSKiB)
			if first.failedClosed() || second.failedClosed() {
				callFailed[g]++
			}
		}

		if cfg.Progress != nil && round >= 0 {
			cfg.Progress(round+1, cfg.Warmup+cfg.Runs)
		}
	}

	for g, grp := range cfg.Groups {
		if failed[g] == len(perProcess[g]) {
			return rep, fmt.Errorf("%s %s: every measured call failed closed", grp.Client, grp.Event)
		}
	}

	// Linux carries the peak RSS of the parent over to a child it starts: the RSS of an empty
	// process is the harness's own, and an RSS of a hook close to it is not the hook's.
	var overhead []float64

	for range cfg.Runs {
		s, err := cfg.Overhead(ctx)
		if err != nil {
			return rep, fmt.Errorf("harness overhead: %w", err)
		}

		overhead, rep.HarnessRSSKiB = append(overhead, s.MS), max(rep.HarnessRSSKiB, s.RSSKiB)
	}

	for g, grp := range cfg.Groups {
		rep.PerProcess = append(rep.PerProcess, processRow{Client: grp.Client, Event: grp.Event, stats: summarize(perProcess[g]), PeakRSSKiB: rss[g], FailedClosed: failed[g]})
		if ms, ok := perCall[g]; ok {
			rep.PerCall = append(rep.PerCall, callRow{Client: grp.Client, Event: grp.Event, stats: summarize(ms), PeakRSSKiB: callRSS[g], FailedClosed: callFailed[g]})
		}
	}

	rep.CacheMiss, rep.HarnessOverhead = summarize(miss), summarize(overhead)
	if cfg.Steps {
		if len(steps) == 0 {
			return rep, errors.New("no process wrote a step timing line: build the binary with -tags benchsteps")
		}

		rep.Steps = aggregateSteps(steps)
	}

	return rep, nil
}

// unique returns payload with run n appended to its call ids (tool_use_id, generation_id).
// A payload that is not a JSON object is sent unchanged.
func unique(payload []byte, n int) []byte {
	var m map[string]json.RawMessage
	if json.Unmarshal(payload, &m) != nil {
		return payload
	}

	for _, key := range []string{"tool_use_id", "generation_id"} {
		var id string
		if raw, ok := m[key]; ok && json.Unmarshal(raw, &id) == nil {
			m[key], _ = json.Marshal(fmt.Sprintf("%s-b%d", id, n)) //nolint:errchkjson // a string always encodes
		}
	}

	out, err := json.Marshal(m)
	if err != nil {
		return payload
	}

	return out
}

// cursorPair builds the preToolUse payload that Cursor sends before the specific event of the
// same call: same conversation and generation, the tool and input of the specific payload.
func cursorPair(specific []byte, event string) []byte {
	var m map[string]json.RawMessage
	_ = json.Unmarshal(specific, &m) // a payload that is not an object yields a bare preToolUse

	str := func(key string) string {
		var s string
		_ = json.Unmarshal(m[key], &s) // absent or not a string: empty

		return s
	}

	pre := map[string]any{"hook_event_name": "preToolUse", "tool_use_id": "bench-" + str("generation_id")}
	for _, key := range []string{"conversation_id", "generation_id", "model", "cursor_version", "workspace_roots", "user_email", "transcript_path", "cwd"} {
		if v, ok := m[key]; ok {
			pre[key] = v
		}
	}

	switch event {
	case "beforeShellExecution":
		pre["tool_name"], pre["tool_input"] = "Shell", map[string]string{"command": str("command"), "working_directory": str("cwd")}
	case "beforeReadFile":
		pre["tool_name"], pre["tool_input"] = "Read", map[string]string{"file_path": str("file_path")}
	case "beforeMCPExecution":
		input := json.RawMessage(`{}`)
		if s := strings.TrimSpace(str("tool_input")); strings.HasPrefix(s, "{") && json.Valid([]byte(s)) {
			input = json.RawMessage(s)
		} else if raw := bytes.TrimSpace(m["tool_input"]); bytes.HasPrefix(raw, []byte("{")) {
			input = raw
		}

		pre["tool_name"], pre["tool_input"] = "MCP:"+str("tool_name"), input
	}

	out, err := json.Marshal(pre)
	if err != nil {
		return []byte(`{"hook_event_name":"preToolUse"}`)
	}

	return out
}

// summarize returns nearest-rank percentiles of ms, rounded to microseconds.
func summarize(ms []float64) stats {
	if len(ms) == 0 {
		return stats{}
	}

	sorted := slices.Sorted(slices.Values(ms))
	rank := func(p float64) float64 {
		i := int(math.Ceil(p*float64(len(sorted))/100)) - 1
		return round(sorted[min(max(i, 0), len(sorted)-1)])
	}

	return stats{N: len(sorted), P50: rank(50), P95: rank(95), P99: rank(99), Max: round(sorted[len(sorted)-1])}
}

func round(ms float64) float64 { return math.Round(ms*1000) / 1000 }

// latencyCmd is `benchhook latency --binary ./dist/secruna --runs 500 --warmup 20 [--steps]`.
func latencyCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("latency", flag.ContinueOnError)
	fs.SetOutput(stderr)
	binary := fs.String("binary", "", "the secruna binary to measure")
	runs := fs.Int("runs", 500, "measured rounds per client and event")
	warmup := fs.Int("warmup", 20, "unmeasured rounds before the runs")
	missRuns := fs.Int("miss-runs", 10, "cache-miss calls, each on a fresh home")
	corpus := fs.String("corpus", "testdata/fixtures/hook-payloads", "payload corpus <client>/<event>/*.json")
	out := fs.String("out", "bench/latency.json", "report file")
	withSteps := fs.Bool("steps", false, "aggregate the step timings of a benchsteps build")
	timeout := fs.Duration("timeout", spawnTimeout, "time after which a hook process is killed and the run stops")
	enrolled := fs.Bool("enrolled", false, "measure an enrolled device: each home holds control/device.json and an "+
		"applied.json naming --binary, so the hook spawns secruna sync detached as it does when enrolled")

	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *binary == "" ||
		*runs < 1 || *runs > maxRuns || *warmup < 0 || *warmup > maxRuns || *missRuns < 1 || *missRuns > 1000 ||
		*timeout < minSpawnTimeout || *timeout > maxSpawnTimeout {
		return fail(stderr, exitUsage, "latency: --binary is required; --runs 1-%d, --warmup 0-%d, --miss-runs 1-1000, --timeout %s-%s", maxRuns, maxRuns, minSpawnTimeout, maxSpawnTimeout)
	}

	bin, err := filepath.Abs(*binary)
	if err != nil {
		return fail(stderr, exitUsage, "latency: --binary is not a usable path")
	}

	groups, err := loadCorpus(*corpus)
	if err != nil {
		return fail(stderr, exitFail, "latency: %v", err)
	}

	pol, err := genPolicy(200, 20, 50)
	if err != nil {
		return fail(stderr, exitInternal, "latency: %v", err)
	}

	tmp, err := os.MkdirTemp("", "benchhook-")
	if err != nil {
		return fail(stderr, exitInternal, "latency: cannot create a temporary directory")
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	homes := 0
	cfg := latencyConfig{
		Runs: *runs, Warmup: *warmup, MissRuns: *missRuns, Steps: *withSteps, Groups: groups,
		NewHome: func() (string, error) {
			homes++
			home, err := newHome(tmp, homes, pol)
			if err == nil && *enrolled {
				err = enrol(home, bin)
			}

			return home, err
		},
		Ready: func(home string) error { return homeReady(home, *enrolled) },
		Spawn: hookSpawner(bin, *timeout),
		Overhead: func(ctx context.Context) (sample, error) {
			return timeCommand(ctx, spawnTimeout, overheadCommand)
		},
		Progress: progressTo(stderr),
	}

	rep, err := measure(ctx, cfg)
	if err != nil {
		return fail(stderr, exitFail, "latency: %v", err)
	}

	rep.Policy = benchPolicy

	raw, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return exitInternal
	}

	if err := os.WriteFile(*out, append(raw, '\n'), 0o600); err != nil {
		return fail(stderr, exitInternal, "latency: cannot write the report")
	}

	if *withSteps {
		if err := printSteps(stdout, rep.Steps); err != nil {
			return exitInternal
		}
	}

	return exitOK
}

// hookSpawner runs bin as the hook, killed after timeout.
func hookSpawner(bin string, timeout time.Duration) spawner {
	return func(ctx context.Context, home, client, event string, payload []byte) (sample, error) {
		return timeCommand(ctx, timeout, func(ctx context.Context) *exec.Cmd {
			cmd := exec.CommandContext(ctx, bin, "guard", "hook", "--client", client, "--event", event, "--home", home) //nolint:gosec // G204: the binary under test, named by the operator
			cmd.Env = append(os.Environ(), "SECRUNA_HOME="+home)
			cmd.Stdin = bytes.NewReader(payload)

			return cmd
		})
	}
}

// progressTo writes about twenty lines per run to w, the last one for the last round. The
// lines are information for the operator: a failed write does not stop the measurement.
func progressTo(w io.Writer) func(done, total int) {
	return func(done, total int) {
		if done%max(total/20, 1) == 0 || done == total {
			_, _ = fmt.Fprintf(w, "latency: %d/%d rounds\n", done, total)
		}
	}
}

// newHome creates a state directory of mode 0700 holding the benchmark policy as the user layer.
func newHome(tmp string, n int, pol []byte) (string, error) {
	home := filepath.Join(tmp, fmt.Sprintf("home-%04d", n))
	if err := os.Mkdir(home, 0o700); err != nil {
		return "", errors.New("cannot create a home")
	}

	resolved, err := filepath.EvalSymlinks(home)
	if err != nil {
		return "", errors.New("cannot resolve a home")
	}

	if err := os.WriteFile(filepath.Join(resolved, "policy.yaml"), pol, 0o600); err != nil {
		return "", errors.New("cannot write the policy")
	}

	return resolved, nil
}

// enrol makes home look enrolled to the hook: control/device.json exists (the hook reads nothing else of it) and
// state/applied.json names bin as binary.path, the program the hook spawns as secruna sync. The device record is
// not a complete enrolment, so the spawned sync refuses it at once and contacts no Control.
func enrol(home, bin string) error {
	applied, err := json.Marshal(map[string]any{"schema": "secruna.applied/v1", "binary": map[string]string{"path": bin}, "installs": []any{}})
	if err != nil {
		return errors.New("cannot encode applied.json")
	}

	for name, content := range map[string][]byte{
		"control/device.json": []byte(`{"schema":"secruna.device/v1"}`),
		"state/applied.json":  applied,
	} {
		path := filepath.Join(home, filepath.FromSlash(name))
		if os.MkdirAll(filepath.Dir(path), 0o700) != nil || os.WriteFile(path, content, 0o600) != nil {
			return errors.New("cannot enrol a home")
		}
	}

	return nil
}

// homeReady reports what the first call of a home did not do: compile the policy and, when enrolled, start secruna
// sync. The hook writes state/sync.spawn when it decides to spawn and state/sync.spawn_failed when the start
// failed; without this check a hook that spawns nothing would be measured as that of an enrolled device.
func homeReady(home string, enrolled bool) error {
	state := filepath.Join(home, "state")
	if _, err := os.Stat(filepath.Join(state, "compiled", "index.json")); err != nil {
		return errors.New("no compiled policy")
	}

	if !enrolled {
		return nil
	}

	if _, err := os.Stat(filepath.Join(state, "sync.spawn")); err != nil {
		return errors.New("the hook of an enrolled home spawned no sync")
	}

	if _, err := os.Stat(filepath.Join(state, "sync.spawn_failed")); !errors.Is(err, os.ErrNotExist) {
		return errors.New("the hook of an enrolled home could not start its sync")
	}

	return nil
}

// overheadCommand is the empty process whose spawn time is the harness overhead.
func overheadCommand(ctx context.Context) *exec.Cmd {
	if runtime.GOOS == "windows" {
		return exec.CommandContext(ctx, filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), "/d", "/c", "exit 0") //nolint:gosec // G204: a fixed system program
	}

	return exec.CommandContext(ctx, "/usr/bin/true")
}

// timeProcess times a command that was built on the caller's context: the timeout cannot
// kill it, only refuse its sample after it exits (the kill sub-command).
func timeProcess(ctx context.Context, cmd *exec.Cmd) (sample, error) {
	return timeCommand(ctx, spawnTimeout, func(context.Context) *exec.Cmd { return cmd })
}

// timeCommand runs the command that build makes for a context ending after timeout, so that
// a process still running then is killed, and measures Start to Wait, ru_maxrss and the exit
// code. A non-zero exit is a hook answer (failed closed is exit 2), not an error; a process
// that cannot start, is killed at the timeout or dies of a signal is.
func timeCommand(ctx context.Context, timeout time.Duration, build func(context.Context) *exec.Cmd) (sample, error) {
	r := runMeasured(ctx, timeout, build)
	if r.startErr != nil {
		return sample{}, errors.New("the process did not start")
	}

	if r.timedOut {
		return sample{}, fmt.Errorf("the process did not exit within %s and was killed", timeout)
	}

	if !r.exited() {
		return sample{}, errors.New("the process did not exit normally")
	}

	return r.sample, nil
}

// processRun is how one measured process ended. The sample is set once it has started.
type processRun struct {
	sample            sample
	state             *os.ProcessState
	startErr, waitErr error
	timedOut          bool // its context ended first: the timeout, or the end of the run
}

// exited reports whether the process ended by itself with an exit code.
func (r processRun) exited() bool {
	var exitErr *exec.ExitError

	return (r.waitErr == nil || errors.As(r.waitErr, &exitErr)) && r.state != nil && r.state.Exited()
}

func runMeasured(ctx context.Context, timeout time.Duration, build func(context.Context) *exec.Cmd) processRun {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := build(ctx)

	var errBuf bytes.Buffer

	cmd.Stdout, cmd.Stderr = io.Discard, &errBuf
	cmd.Cancel = func() error { return cmd.Process.Kill() }
	cmd.WaitDelay = time.Second // a child that keeps the pipes open does not block Wait

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return processRun{startErr: err}
	}

	rss, werr := waitMeasured(cmd)
	elapsed := time.Since(start)

	return processRun{
		sample: sample{
			MS:     float64(elapsed) / float64(time.Millisecond),
			RSSKiB: rss,
			Exit:   cmd.ProcessState.ExitCode(), // -1 after a signal
			Stderr: errBuf.Bytes(),
		},
		state: cmd.ProcessState, waitErr: werr, timedOut: ctx.Err() != nil,
	}
}

// rssKiB converts ru_maxrss to KiB: macOS reports bytes, Linux and the BSDs KiB.
func rssKiB(goos string, maxrss int64) int64 {
	if goos == "darwin" || goos == "ios" {
		return maxrss / 1024
	}

	return maxrss
}

// loadCorpus reads <dir>/<client>/<event>/*.json in name order. Other entries are left out; an
// event directory without a payload is an error, because its latency would be missing silently.
func loadCorpus(dir string) ([]group, error) {
	clients, err := os.ReadDir(dir)
	if err != nil {
		return nil, errors.New("cannot read the corpus directory")
	}

	var (
		groups []group
		files  int
	)

	for _, c := range clients {
		if !c.IsDir() {
			continue
		}

		events, err := os.ReadDir(filepath.Join(dir, c.Name()))
		if err != nil {
			return nil, errors.New("cannot read a client directory of the corpus")
		}

		for _, e := range events {
			if !e.IsDir() {
				continue
			}

			g := group{Client: c.Name(), Event: e.Name()}

			entries, err := os.ReadDir(filepath.Join(dir, c.Name(), e.Name()))
			if err != nil {
				return nil, errors.New("cannot read an event directory of the corpus")
			}

			for _, entry := range entries {
				if !strings.HasSuffix(entry.Name(), ".json") {
					continue
				}

				if files++; files > maxCorpusFiles {
					return nil, fmt.Errorf("the corpus has more than %d files", maxCorpusFiles)
				}

				raw, err := readBounded(filepath.Join(dir, c.Name(), e.Name(), entry.Name()), maxPayloadBytes)
				if err != nil {
					return nil, err
				}

				g.Payloads = append(g.Payloads, corpusForOS(runtime.GOOS, raw))
			}

			if len(g.Payloads) == 0 {
				return nil, fmt.Errorf("the corpus has no payload for %s %s", g.Client, g.Event)
			}

			groups = append(groups, g)
		}
	}

	return groups, nil
}

// corpusForOS adapts the fixture home to the home a real user of goos has. Keep command
// operands, working directories and workspace roots under the same home.
//
// The fixtures stay written with /home/alice: the hook's functional tests compare decisions and
// output bytes for exactly those payloads, so Linux paths remain covered there. The benchmark
// measures what a user of the host sees instead. On macOS /home is an automount point (auto_master
// maps it to auto_home), and every lookup below it, as the hook does when it normalises a path
// and looks for a repository, waits on the automounter for about 11 ms, while user homes live
// under /Users. On Windows the home is C:/Users/alice.
func corpusForOS(goos string, raw []byte) []byte {
	switch goos {
	case "windows":
		return bytes.ReplaceAll(raw, []byte("/home/alice/"), []byte("C:/Users/alice/"))
	case "darwin":
		raw = bytes.ReplaceAll(raw, []byte("/home/alice/"), []byte("/Users/alice/"))
		return bytes.ReplaceAll(raw, []byte(`/home/alice"`), []byte(`/Users/alice"`))
	default:
		return raw
	}
}

func readBounded(name string, limit int64) ([]byte, error) {
	f, err := os.Open(name) //nolint:gosec // G304: a file the operator names
	if err != nil {
		return nil, fmt.Errorf("cannot read %s", filepath.Base(name))
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s is unreadable or larger than %d bytes", filepath.Base(name), limit)
	}

	return raw, nil
}

// compareReports is the CI gate (NFR-0.5, guard-runtime §2.4 and §20.1 item 5): every p95
// of the baseline, per process and per call, must be measured in current and be at most
// maxPct percent higher; every group of current must have a baseline; the peak RSS must be
// measured and below maxRSSKiB. The two reports must be comparable: the same schema, platform,
// runs, warm-up and policy, the same number of samples per row, and no row with more calls
// that failed closed than the baseline. It returns the violations; none means pass.
func compareReports(base, cur report, maxPct float64, maxRSSKiB int64) []string {
	var v []string

	if base.Schema != reportSchema {
		v = append(v, fmt.Sprintf("the baseline schema %q is not %q", base.Schema, reportSchema))
	}

	for _, f := range []struct {
		name      string
		base, cur any
	}{
		{"schema", base.Schema, cur.Schema},
		{"goos", base.GOOS, cur.GOOS},
		{"goarch", base.GOARCH, cur.GOARCH},
		{"runs", base.Runs, cur.Runs},
		{"warmup", base.Warmup, cur.Warmup},
		{"policy", base.Policy, cur.Policy},
	} {
		if f.base != f.cur {
			v = append(v, fmt.Sprintf("not comparable: %s is %v, the baseline's %v", f.name, f.cur, f.base))
		}
	}

	switch {
	case cur.PeakRSSKiB <= 0:
		v = append(v, "peak RSS was not measured")
	case cur.PeakRSSKiB >= maxRSSKiB:
		v = append(v, fmt.Sprintf("peak RSS %d KiB reaches the limit of %d KiB", cur.PeakRSSKiB, maxRSSKiB))
	}

	baseRows, curRows := keyedRows(base), keyedRows(cur)
	if len(baseRows) == 0 {
		v = append(v, "the baseline has no figures")
	}

	found := map[string]keyedStats{}
	for _, r := range curRows {
		found[r.key] = r
	}

	for _, b := range baseRows {
		cr, ok := found[b.key]
		c := cr.s

		switch {
		case b.s.N == 0 || b.s.P95 <= 0:
			v = append(v, b.key+": the baseline has no samples")
		case !ok || c.N == 0 || c.P95 <= 0:
			v = append(v, b.key+": not measured")
		case c.N != b.s.N:
			v = append(v, fmt.Sprintf("%s: %d samples, the baseline %d", b.key, c.N, b.s.N))
		case cr.failed > b.failed:
			v = append(v, fmt.Sprintf("%s: %d calls failed closed, the baseline %d", b.key, cr.failed, b.failed))
		case c.P95 > b.s.P95*(1+maxPct/100):
			v = append(v, fmt.Sprintf("%s: p95 %.3f ms is more than %g %% above the baseline %.3f ms", b.key, c.P95, maxPct, b.s.P95))
		}

		delete(found, b.key)
	}

	for _, r := range curRows {
		if _, extra := found[r.key]; extra {
			v = append(v, r.key+": no baseline")
		}
	}

	return v
}

type keyedStats struct {
	key    string
	s      stats
	failed int
}

// keyedRows lists the per-process and per-call figures of rep in report order.
func keyedRows(rep report) []keyedStats {
	out := make([]keyedStats, 0, len(rep.PerProcess)+len(rep.PerCall))
	for _, r := range rep.PerProcess {
		out = append(out, keyedStats{"per process " + r.Client + "/" + r.Event, r.stats, r.FailedClosed})
	}

	for _, r := range rep.PerCall {
		out = append(out, keyedStats{"per call " + r.Client + "/" + r.Event, r.stats, r.FailedClosed})
	}

	return out
}

// compareCmd is `benchhook compare --baseline FILE [--current bench/latency.json]`.
func compareCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	fs.SetOutput(stderr)
	baseline := fs.String("baseline", "", "stored baseline, e.g. bench/baseline-linux-amd64.json")
	current := fs.String("current", "bench/latency.json", "report of this run")
	maxPct := fs.Float64("max-regression", 20, "allowed p95 regression in percent (NFR-0.5)")
	maxRSS := fs.Int64("max-rss-mib", 40, "peak RSS that fails (guard-runtime.md §2.4)")

	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *baseline == "" || *maxPct < 0 || *maxRSS < 1 {
		return fail(stderr, exitUsage, "compare: --baseline is required")
	}

	var reps [2]report

	for i, name := range []string{*baseline, *current} {
		raw, err := readBounded(name, maxReportBytes)
		if err != nil {
			return fail(stderr, exitFail, "compare: %v", err)
		}

		if err := json.Unmarshal(raw, &reps[i]); err != nil {
			return fail(stderr, exitFail, "compare: %s is not a latency report", filepath.Base(name))
		}
	}

	violations := compareReports(reps[0], reps[1], *maxPct, *maxRSS*1024)
	for _, line := range violations {
		if _, err := fmt.Fprintln(stderr, "FAIL", line); err != nil {
			return exitInternal
		}
	}

	if len(violations) > 0 {
		return exitFail
	}

	if _, err := fmt.Fprintln(stdout, "pass: no p95 regression above the limit, peak RSS below the limit"); err != nil {
		return exitInternal
	}

	return exitOK
}
