// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"errors"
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
// second and records <home>/done/<pid>. Its arguments must be exactly those of guard-runtime §2.6.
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
	home := t.TempDir()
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
		stampAge time.Duration // 0: no state/sync.spawn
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := enrolledHome(t, bin)
			if !tc.enrolled {
				if err := os.Remove(filepath.Join(home, "control", "device.json")); err != nil {
					t.Fatal(err)
				}
			}
			stamp := filepath.Join(home, "state", "sync.spawn")
			if tc.stampAge > 0 {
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
			// The recorded start failed, so the hook reports it; the stamp was renamed into place.
			if failed != 1 {
				t.Errorf("failed spawns reported: %d, want 1", failed)
			}
			if _, err := os.Stat(stamp); err != nil {
				t.Errorf("state/sync.spawn: %v", err)
			}
			if left, _ := filepath.Glob(stamp + ".*"); slices.ContainsFunc(left, func(p string) bool { return !strings.HasSuffix(p, ".lock") }) {
				t.Errorf("temporary stamps left: %v", left)
			}
		})
	}
}

// A binary path that is absent, relative or not a file is never started (SEC-36); it counts as a failed spawn.
func TestSpawnRefusesBinaryPath(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	for name, bin := range map[string]string{"relative": "secruna", "empty": "", "missing": "/nonexistent/secruna", "directory": "/"} {
		t.Run(name, func(t *testing.T) {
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
	home := t.TempDir()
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
	payload := sessionStartPayload
	cmd := exec.CommandContext(t.Context(), os.Args[0], "hook-helper", "--client", "claude-code", "--event", "SessionStart", "--home", home) //nolint:gosec // G702: the test binary itself, re-run as a hook process.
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
	waitFor(t, "a spawned sync", func() bool { return len(names(t, filepath.Join(home, "spawned"))) > 0 })
	waitFor(t, "the sync holding the lock to finish", func() bool {
		return len(names(t, filepath.Join(home, "done"))) == len(names(t, filepath.Join(home, "network")))
	})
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
