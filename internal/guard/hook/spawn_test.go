// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/platform/fslock"
)

// helperMain lets the test binary stand in for the processes of the spawn tests: "hook-helper <args>" is one hook
// process (Main with the given command line and the payload on standard input), "sync <args>" is the spawned secruna
// sync, "client-helper" is a client that lives until its standard input closes, and "group-leader <home>" is a
// client that runs one hook itself (groupLeader). Each ends the process; for an ordinary test run it returns.
func helperMain() {
	if len(os.Args) < 2 {
		return
	}
	switch os.Args[1] {
	case "hook-helper":
		Main(os.Args[2:], func(string) string { return "" }, "0.0.0-test") // does not return
	case "sync":
		fakeSync(os.Args[2:])
		os.Exit(0)
	case "client-helper":
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	case "group-leader":
		groupLeader(os.Args[2])
		os.Exit(0)
	}
}

// sessionStartPayload is the Claude Code SessionStart input of the spawn tests.
const sessionStartPayload = `{"session_id":"4f1c2a90-7b3e-4d1a-9c55-2e8f0a6b1d37","transcript_path":"/tmp/t.jsonl","cwd":"/tmp","hook_event_name":"SessionStart","source":"startup"}`

// groupLeader stands in for a client process that keeps the hook's process group alive: it runs one SessionStart
// hook as its child (same console, same process group) and then waits until it is ended.
func groupLeader(home string) {
	cmd := exec.CommandContext(context.Background(), os.Args[0], "hook-helper", "--client", "claude-code", "--event", "SessionStart", "--home", home) //nolint:gosec // G204: the test binary itself, re-run as a hook process.
	cmd.Env = append(cmd.Environ(), "SECRUNA_HOME="+home)
	cmd.Stdin = strings.NewReader(sessionStartPayload)
	_ = cmd.Run()
	time.Sleep(30 * time.Second)
}

// fakeSync records its start in <home>/spawned/<pid>, takes state/sync.lock as secruna sync does (non-blocking;
// exit at once when held), records the network work it would do in <home>/network/<pid>, holds the lock for one
// second and records <home>/done/<pid>; it records <home>/exited/<pid> last, whichever way it ends. Its arguments
// must be exactly those of guard-runtime §2.6.
func fakeSync(args []string) {
	if len(args) != 5 || args[0] != "--background" || args[1] != "--reason" || args[3] != "--home" {
		os.Exit(3)
	}
	home, pid := args[4], strconv.Itoa(os.Getpid())
	mark := func(dir string) {
		_ = os.MkdirAll(filepath.Join(home, dir), 0o700)                        //nolint:gosec // G703: the test's own temporary home, passed by the hook under test.
		_ = os.WriteFile(filepath.Join(home, dir, pid), []byte(args[2]), 0o600) //nolint:gosec // G703: the test's own temporary home, passed by the hook under test.
	}
	mark("spawned")
	defer mark("exited")
	lock, err := fslock.Acquire(context.Background(), filepath.Join(home, "state", "sync.lock"), fslock.Options{Budget: time.Nanosecond, Sleep: func(time.Duration) {}})
	if err != nil {
		return
	}
	mark("network")
	time.Sleep(time.Second)
	mark("done")
	_ = lock.Release()
}

// enrolledHome is a home with control/device.json and an applied.json whose binary.path is bin.
func enrolledHome(t *testing.T, bin string) string {
	t.Helper()
	home := privateDir(t)
	for name, content := range map[string]string{
		"control/device.json": `{"schema":"secruna.device/v1","device_id":"dev_00000000000000000000000001"}`,
		"state/applied.json":  `{"schema":"secruna.applied/v1","binary":{"path":` + strconv.Quote(bin) + `},"installs":[]}`,
	} {
		path := filepath.Join(home, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// started is one recorded process start.
type started struct {
	name string
	argv []string
	attr *os.ProcAttr
}

// TestSpawnConditions: the hook starts secruna sync only when the device is enrolled and either the event is a
// session start or state/sync.spawn is at least 60 s old (or absent), and never within 1 s of another spawn. The
// start uses the absolute binary path of applied.json, the arguments, directory, streams and reduced environment of
// guard-runtime §2.6, and releases the process.
func TestSpawnConditions(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	bin := filepath.Join(t.TempDir(), "secruna")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		session  bool
		enrolled bool
		stampAge time.Duration // 0: no state/sync.spawn; negative: a stamp in the future
		want     string        // the --reason of the start; "": none
	}{
		{name: "not enrolled", session: true, want: ""},
		{name: "not enrolled, stale stamp", stampAge: time.Hour, want: ""},
		{name: "first hook", enrolled: true, want: "hook"},
		{name: "hook, stamp 10 s old", enrolled: true, stampAge: 10 * time.Second, want: ""},
		{name: "hook, stamp 59 s old", enrolled: true, stampAge: 59 * time.Second, want: ""},
		{name: "hook, stamp 60 s old", enrolled: true, stampAge: 60 * time.Second, want: "hook"},
		{name: "session start, stamp 10 s old", session: true, enrolled: true, stampAge: 10 * time.Second, want: "session_start"},
		{name: "session start, stamp 0.5 s old (lost the race)", session: true, enrolled: true, stampAge: 500 * time.Millisecond, want: ""},
		{name: "hook, stamp 0.5 s in the future (another hook just won)", enrolled: true, stampAge: -500 * time.Millisecond, want: ""},
		{name: "session start, stamp 60 s in the future", session: true, enrolled: true, stampAge: -60 * time.Second, want: ""},
		{name: "hook, stamp 61 s in the future (clock set back)", enrolled: true, stampAge: -61 * time.Second, want: "hook"},
		{name: "session start, stamp 2 days in the future (clock set back)", session: true, enrolled: true, stampAge: -48 * time.Hour, want: "session_start"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := enrolledHome(t, bin)
			if !tc.enrolled {
				if err := os.Remove(filepath.Join(home, "control", "device.json")); err != nil {
					t.Fatal(err)
				}
			}
			stamp := filepath.Join(home, "state", "sync.spawn")
			if tc.stampAge != 0 {
				if err := os.WriteFile(stamp, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(stamp, now.Add(-tc.stampAge), now.Add(-tc.stampAge)); err != nil {
					t.Fatal(err)
				}
			}
			var got []started
			failed := 0
			env := map[string]string{
				"HOME": "/home/alice", "PATH": "/usr/bin", "LANG": "C.UTF-8", "HTTPS_PROXY": "http://proxy.example.com",
				"SECRUNA_HOME": "/elsewhere", "AWS_SECRET_ACCESS_KEY": "x", "CLAUDE_PROJECT_DIR": "/repo",
			}
			ok := spawnSync(t.Context(), syncSpawn{
				Home: home, Session: tc.session, Now: func() time.Time { return now },
				Env: func(k string) string { return env[k] },
				Start: func(name string, argv []string, attr *os.ProcAttr) (*os.Process, error) {
					got = append(got, started{name, argv, attr})
					return nil, errors.New("recorded only")
				},
				Failed: func(context.Context) { failed++ },
			})
			if tc.want == "" {
				if ok || len(got) != 0 || failed != 0 {
					t.Fatalf("spawned %v (ok %v, failed %d), want no start", got, ok, failed)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("starts: %v, want one", got)
			}
			s := got[0]
			if diff := cmp.Diff([]string{bin, "sync", "--background", "--reason", tc.want, "--home", home}, s.argv); s.name != bin || diff != "" {
				t.Errorf("start %q: argv (-want +got): %s", s.name, diff)
			}
			if s.attr.Dir != home || len(s.attr.Files) != 3 || s.attr.Sys == nil {
				t.Errorf("attributes: %+v", s.attr)
			}
			for _, f := range s.attr.Files {
				if f == nil || f.Name() != os.DevNull {
					t.Errorf("stream %v, want the null device", f)
				}
			}
			wantEnv := []string{"HOME=/home/alice", "HTTPS_PROXY=http://proxy.example.com", "LANG=C.UTF-8", "PATH=/usr/bin"}
			if diff := cmp.Diff(wantEnv, slices.Sorted(slices.Values(s.attr.Env))); diff != "" {
				t.Errorf("environment (-want +got): %s", diff)
			}
			// The recorded start failed, so the hook reports it; the stamp, dated now, was renamed into place.
			if failed != 1 {
				t.Errorf("failed spawns reported: %d, want 1", failed)
			}
			if info, err := os.Stat(stamp); err != nil || !info.ModTime().Equal(now) {
				t.Errorf("state/sync.spawn: %v (%v), want one dated %v", info, err, now)
			}
			if left, _ := filepath.Glob(stamp + ".*"); slices.ContainsFunc(left, func(p string) bool { return !strings.HasSuffix(p, ".lock") }) {
				t.Errorf("temporary stamps left: %v", left)
			}
		})
	}
}

// A binary path that is absent, relative or not a file is never started (SEC-36); it counts as a failed spawn. The
// relative path names a regular file in the working directory, so only the absolute-path check refuses it.
func TestSpawnRefusesBinaryPath(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	for name, bin := range map[string]string{"relative": "secruna", "empty": "", "missing": "/nonexistent/secruna", "directory": "/"} {
		t.Run(name, func(t *testing.T) {
			if name == "relative" {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, bin), []byte("#!/bin/sh\n"), 0o700); err != nil {
					t.Fatal(err)
				}
				t.Chdir(dir)
			}
			home := enrolledHome(t, bin)
			starts, failed := 0, 0
			ok := spawnSync(t.Context(), syncSpawn{
				Home: home, Session: true, Now: func() time.Time { return now }, Env: func(string) string { return "" },
				Start:  func(string, []string, *os.ProcAttr) (*os.Process, error) { starts++; return nil, errors.New("x") },
				Failed: func(context.Context) { failed++ },
			})
			if ok || starts != 0 || failed != 1 {
				t.Fatalf("ok %v, starts %d, failed %d; want no start and one failure", ok, starts, failed)
			}
		})
	}
}

// A failed spawn is logged at most once per hour (state/sync.spawn_failed carries the time of the last one).
func TestSpawnFailureLoggedOncePerHour(t *testing.T) {
	home := privateDir(t)
	at := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	var got []bool
	for _, d := range []time.Duration{0, time.Minute, 59 * time.Minute, time.Hour, time.Hour + time.Second, 2 * time.Hour} {
		got = append(got, spawnFailureDue(t.Context(), home, at.Add(d)))
	}
	if diff := cmp.Diff([]bool{true, false, false, true, false, true}, got); diff != "" {
		t.Fatalf("logged (-want +got): %s", diff)
	}
}

// startHook runs one hook process of the test binary for a Claude Code SessionStart against home, in the process
// group pgid (0: the group of the test).
func startHook(t *testing.T, home string, pgid int) *exec.Cmd {
	t.Helper()
	return startHookEvent(t, home, pgid, "SessionStart", sessionStartPayload)
}

// toolPayload is a Claude Code payload of a tool event (%s): a read of a file outside any repository.
const toolPayload = `{"session_id":"4f1c2a90-7b3e-4d1a-9c55-2e8f0a6b1d37","transcript_path":"/tmp/t.jsonl","cwd":"/tmp","hook_event_name":"%s","tool_name":"Read","tool_input":{"file_path":"/tmp/notes.txt"},"tool_use_id":"call-spawn-1"}`

// startHookEvent runs one hook process of the test binary for the Claude Code event with payload against home, in
// the process group pgid (0: the group of the test).
func startHookEvent(t *testing.T, home string, pgid int, event, payload string) *exec.Cmd {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "hook-helper", "--client", "claude-code", "--event", event, "--home", home) //nolint:gosec // G702: the test binary itself, re-run as a hook process.
	cmd.Env = append(cmd.Environ(), "SECRUNA_HOME="+home)
	cmd.Stdin = bytes.NewReader([]byte(payload))
	groupAttr(cmd, pgid)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd
}

// waitFor polls cond every 20 ms for up to 10 s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 500 {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// waitSettled waits until at least one sync was spawned, every spawned sync has exited, and that has held for two
// seconds, longer than a sync holds the lock: a sync that a hook started but that had not yet recorded its start
// is then counted as well.
func waitSettled(t *testing.T, home string) {
	t.Helper()
	var last string
	var since time.Time
	waitFor(t, "every spawned sync to exit and no other to start", func() bool {
		spawned, exited := names(t, filepath.Join(home, "spawned")), names(t, filepath.Join(home, "exited"))
		state := strings.Join(spawned, ",") // os.ReadDir sorts by name
		if len(spawned) == 0 || !slices.Equal(spawned, exited) || state != last {
			last, since = state, time.Now()
			return false
		}
		return time.Since(since) >= 2*time.Second
	})
}

// TestSpawnRaceParallelHooks (criterion 1): 16 parallel hook processes of a session start on an enrolled device
// start at most two secruna sync processes, and at most one of them does the network work (state/sync.lock).
func TestSpawnRaceParallelHooks(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home := enrolledHome(t, bin)
	var wg sync.WaitGroup
	for range 16 {
		cmd := startHook(t, home, 0)
		wg.Go(func() {
			if err := cmd.Wait(); err != nil {
				t.Errorf("hook: %v", err)
			}
		})
	}
	wg.Wait()
	waitSettled(t, home)
	spawned, network := names(t, filepath.Join(home, "spawned")), names(t, filepath.Join(home, "network"))
	if len(spawned) < 1 || len(spawned) > 2 {
		t.Errorf("sync processes started: %d, want 1 or 2", len(spawned))
	}
	if len(network) != 1 {
		t.Errorf("sync processes that did network work: %d, want 1", len(network))
	}
	for _, pid := range spawned {
		raw, err := os.ReadFile(filepath.Join(home, "spawned", pid))
		if err != nil || string(raw) != "session_start" {
			t.Errorf("sync %s: reason %q (%v), want session_start", pid, raw, err)
		}
	}
}

// TestSpawnFromToolEvent: a tool event (PreToolUse, PostToolUse) of a hook process starts secruna sync with
// --reason hook when no spawn happened yet, and a second hook within 60 s of that spawn starts none: the stamp the
// first one published is not replaced.
func TestSpawnFromToolEvent(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{"PreToolUse", "PostToolUse"} {
		t.Run(event, func(t *testing.T) {
			home := enrolledHome(t, bin)
			stamp := filepath.Join(home, "state", "sync.spawn")
			payload := fmt.Sprintf(toolPayload, event)
			_ = startHookEvent(t, home, 0, event, payload).Wait() // the answer is not under test
			first, err := os.ReadFile(stamp)
			if err != nil {
				t.Fatalf("the first hook published no stamp: %v", err)
			}
			_ = startHookEvent(t, home, 0, event, payload).Wait()
			if second, err := os.ReadFile(stamp); err != nil || !bytes.Equal(first, second) {
				t.Errorf("the second hook within 60 s replaced the stamp (%v): it spawned again", err)
			}
			waitSettled(t, home)
			spawned := names(t, filepath.Join(home, "spawned"))
			if len(spawned) != 1 {
				t.Fatalf("sync processes started: %d, want 1", len(spawned))
			}
			if raw, err := os.ReadFile(filepath.Join(home, "spawned", spawned[0])); err != nil || string(raw) != "hook" {
				t.Errorf("sync reason %q (%v), want hook", raw, err)
			}
		})
	}
}

// TestPipelineLogsSpawnFailure: a tool event through the pipeline on an enrolled device whose sync binary cannot be
// started appends guard.error sync.spawn_failed once per hour. At 30 s no spawn is tried (the 60 s spacing); at 61 s
// the spawn is due and fails again but is not logged; past the hour it is logged again.
func TestPipelineLogsSpawnFailure(t *testing.T) {
	home := enrolledHome(t, filepath.Join(t.TempDir(), "absent"))
	start := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	n := 0
	newID := func() string { n++; return fmt.Sprintf("evt_%026d", n) }
	env := func(k string) string {
		if k == "SECRUNA_UNATTENDED" {
			return "1"
		}
		return ""
	}
	inv := Invocation{Client: "claude-code", Event: "PreToolUse", Home: home}
	marker := filepath.Join(home, "state", "sync.spawn_failed")
	var got []string
	for _, at := range []time.Duration{0, 30 * time.Second, 61 * time.Second, time.Hour + 2*time.Second} {
		in := pipelineInputs{env: env, version: "0.0.0-test", now: func() time.Time { return start.Add(at) }, newID: newID}
		_ = runPipeline(t.Context(), inv, strings.NewReader(fmt.Sprintf(toolPayload, "PreToolUse")), in)
		count := 0
		for _, r := range recordsOfType(pipelineRecords(t, home), "guard.error") {
			if e, _ := r["error"].(map[string]any); e["code"] == "sync.spawn_failed" {
				count++
			}
		}
		info, err := os.Stat(marker)
		if err != nil {
			t.Fatalf("at %v: state/sync.spawn_failed: %v", at, err)
		}
		got = append(got, fmt.Sprintf("%d records, last failure at +%v", count, info.ModTime().Sub(start)))
	}
	want := []string{
		"1 records, last failure at +0s", "1 records, last failure at +0s",
		"1 records, last failure at +0s", "2 records, last failure at +1h0m2s",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("guard.error sync.spawn_failed after each hook (-want +got): %s", diff)
	}
}
