// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// standInTracer replaces strace where no tracer runs (macOS, the unit gate). It writes the trace that a clean strace
// run of the program leaves (its start and its exit), with extra before the exit, and exits with the program's code.
// It observes no system call: the zero-connection proof stays with the Linux egress job. What it lets the real binary
// prove is everything else of the corpus run: the hook reads each payload from stdin, answers with an accepted exit
// code, compiles each policy and logs one policy decision per payload; and the guard commands read the fixture's
// approver-routed policy. Its argument positions follow straceArgv: -o PATH is $5 $6, the binary follows -- at $9.
func standInTracer(t *testing.T, extra string) string {
	t.Helper()
	script := "#!/bin/sh\nout=$6\nshift 9\n" +
		`printf '%s\n' "1 execve(\"$1\", [\"secruna\"], 0x0 /* 0 vars */) = 0" > "$out"` + "\n" +
		"\"$@\"\ncode=$?\n"
	if extra != "" {
		script += "printf '%s\\n' '" + extra + "' >> \"$out\"\n"
	}
	script += `printf '%s\n' "1 +++ exited with $code +++" >> "$out"` + "\nexit \"$code\"\n"
	path := filepath.Join(t.TempDir(), "strace")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

// noProxyHosts is a recording proxy that recorded nothing; the proxied commands contact nothing.
func noProxyHosts(context.Context) (recordingProxy, error) {
	return recordingProxy{address: "127.0.0.1:9", hosts: func() []string { return nil }, close: func() {}}, nil
}

// NFR-3.2, NFR-0.1: the real `secruna` binary runs the whole corpus run and the proxied guard cases through the
// driver's own trace path (stdin, exit codes, transcript), with the stand-in tracer in place of strace.
func TestRealBinaryCorpusRun(t *testing.T) {
	t.Parallel()
	bin := filepath.Join(t.TempDir(), "secruna")
	if out, err := exec.CommandContext(t.Context(), "../../go", "build", "-o", bin, "../../../cmd/secruna").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	clean := standInTracer(t, "")
	run := func(t *testing.T, tracer string, policy bool) (driver, *bytes.Buffer) {
		t.Helper()
		dir := t.TempDir()
		if err := fixture(context.Background(), dir); err != nil {
			t.Fatal(err)
		}
		if !policy {
			if err := os.Remove(filepath.Join(dir, "home", ".secruna", "policy.yaml")); err != nil {
				t.Fatal(err)
			}
		}
		out := &bytes.Buffer{}
		return driver{binary: bin, dir: dir, tracer: tracer, out: out, startProxy: noProxyHosts}, out
	}

	// One shipped policy over the whole corpus keeps the unit gate near a minute; the Linux egress job runs every
	// policy. The run must still pass every check of hookCorpus: at least 180 payloads, the compiled cache and one
	// logged policy decision per payload.
	baseline := t.TempDir()
	shipped, err := filepath.Abs(filepath.Join(realPolicies, "baseline.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(shipped, filepath.Join(baseline, "baseline.yaml")); err != nil {
		t.Fatal(err)
	}
	t.Run("hook corpus", func(t *testing.T) {
		d, out := run(t, clean, true)
		if err := d.hookCorpus(context.Background(), realCorpus, baseline); err != nil {
			t.Fatal(err)
		}
		if err := verifyHookLog(strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")); err != nil {
			t.Fatalf("transcript of the real corpus run refused: %v", err)
		}
	})

	// Negative control: the same run with one connection in each trace fails on the first payload, names it and
	// writes no summary.
	t.Run("hook corpus with a connection", func(t *testing.T) {
		leak := `1 connect(3, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("192.0.2.53")}, 16) = -1 ENETUNREACH`
		d, out := run(t, standInTracer(t, leak), true)
		err := d.hookCorpus(context.Background(), realCorpus, baseline)
		if err == nil || !strings.Contains(err.Error(), "connection or DNS attempt: 192.0.2.53") || !strings.Contains(err.Error(), ".json") {
			t.Fatalf("got %v, want the connection of a named payload", err)
		}
		if strings.Contains(out.String(), "hook corpus:") {
			t.Fatal("summary written for a failed run")
		}
	})

	// The approver-routed call: the real hook takes the route and answers it locally on a device that is not enrolled.
	// Negative control: a connection in its trace fails and writes no line.
	t.Run("approver route", func(t *testing.T) {
		d, out := run(t, clean, true)
		if err := d.hookRouted(context.Background()); err != nil || !strings.Contains(out.String(), hookRouteLine+"\n") {
			t.Fatalf("err %v, log %q", err, out.String())
		}
		leak := `1 connect(3, {sa_family=AF_INET, sin_port=htons(8443), sin_addr=inet_addr("127.0.0.1")}, 16) = -1 ECONNREFUSED`
		d, out = run(t, standInTracer(t, leak), true)
		if err := d.hookRouted(context.Background()); err == nil || !strings.Contains(err.Error(), "connection or DNS attempt: 127.0.0.1") || out.Len() != 0 {
			t.Fatalf("with a connection: err %v, log %q", err, out.String())
		}
	})

	// Why the dry run case takes --allow-fail-open: without it the enforce policy is refused for the Claude Code of
	// unknown version (none is installed in the fixture) before any plan is printed.
	t.Run("dry run without --allow-fail-open", func(t *testing.T) {
		d, _ := run(t, clean, true)
		d.scripted = true
		inv := invocation{args: []string{"guard", "apply", "--dry-run", "--client", "claude-code"}, code: 2, await: "cannot fail closed"}
		if err := d.proxied(context.Background(), inv, nil); err != nil {
			t.Fatal(err)
		}
	})

	// Every guard command except the hook reads the fixture's approver-routed policy: guard status names it and the
	// dry run of guard apply compiles it. Negative control: without the policy file both cases fail.
	for _, policy := range []bool{true, false} {
		t.Run(fmt.Sprintf("guard commands with policy=%t", policy), func(t *testing.T) {
			for _, key := range []string{"guard status", "guard apply"} {
				commands, err := cases(key)
				if err != nil {
					t.Fatal(err)
				}
				for _, c := range commands {
					d, out := run(t, clean, policy)
					d.scripted = true
					err := d.proxied(context.Background(), c, nil)
					reads := strings.Contains(strings.Join(c.args, " "), "--json") || strings.Contains(strings.Join(c.args, " "), "--dry-run")
					switch {
					case policy && err != nil:
						t.Errorf("secruna %s: %v", strings.Join(c.args, " "), err)
					case policy && !strings.Contains(out.String(), ": recorded hosts none\n"):
						t.Errorf("secruna %s: no proxy recording in %q", strings.Join(c.args, " "), out.String())
					case !policy && reads && err == nil:
						t.Errorf("secruna %s passed without the approver-routed policy", strings.Join(c.args, " "))
					}
				}
			}
		})
	}
}
