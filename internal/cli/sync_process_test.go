// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/controlclient/bundletest"
	"github.com/secruna/secruna/internal/platform/fslock"
)

// syncChild is the first argument of the child processes of TestSyncProcessesStartedTogether; the home follows it.
const syncChild = "sync-child"

// contacted is what a child prints when it sends its first request.
const contacted = "contacting Control"

// TestSyncProcessChild is not a test of its own: it is the child process of TestSyncProcessesStartedTogether and
// returns at once in every other run. It runs secruna sync against a fake Control that holds back its first answer
// until standard input is closed.
func TestSyncProcessChild(t *testing.T) {
	if flag.NArg() != 2 || flag.Arg(0) != syncChild {
		return
	}
	var first sync.Once
	vectors := bundletest.Vectors(t, "../..")
	documents := map[string][]byte{"/v1/device/membership": vectors["BV-04"].Envelope, "/v1/device/bundle": vectors["BV-01"].Envelope}
	uploads := &strictControl{chain: eventChainPattern(t)}
	control := roundTrip(func(r *http.Request) (*http.Response, error) {
		first.Do(func() {
			fmt.Println(contacted)
			_, _ = io.Copy(io.Discard, os.Stdin)
		})
		if body, ok := documents[r.URL.Path]; ok {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
		}
		return uploads.RoundTrip(r)
	})
	now := func() time.Time { return time.Date(2026, 11, 22, 15, 0, 0, 0, time.UTC) }
	ctx := cli.WithSyncTransport(t.Context(), now, ed25519.NewKeyFromSeed(make([]byte, 32)), control)
	var stdout, stderr bytes.Buffer
	if code := cli.Run(ctx, []string{"sync", "--home", flag.Arg(1), "--reason", "manual"}, &stdout, &stderr, cli.Build{Version: "0.1.0"}); code != cli.ExitOK {
		t.Fatalf("sync exit %d: %s", code, stderr.String())
	}
}

// TestSyncProcessesStartedTogether starts two secruna sync processes on one home. Control holds back its answer, so
// the first process to end is the one that found the lock taken: it exits 0 without a request while the other still
// works. The other then applies the bundle and exits 0.
func TestSyncProcessesStartedTogether(t *testing.T) {
	home := filepath.Join(t.TempDir(), ".secruna")
	enrolFixture(t, home, "https://control.example.com", ed25519.NewKeyFromSeed(make([]byte, 32)))
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second) // ends hung children only
	defer cancel()
	type child struct {
		out     bytes.Buffer
		release io.Closer
		err     error
	}
	done := make(chan *child, 2)
	running := map[*child]bool{}
	for range 2 {
		c := &child{}
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSyncProcessChild$", syncChild, home) //nolint:gosec // G702: the test binary starts itself as the child.
		cmd.Stdout, cmd.Stderr = &c.out, &c.out
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		c.release = stdin
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		running[c] = true
		go func() { c.err = cmd.Wait(); done <- c }()
	}
	idle := <-done
	if idle.err != nil || strings.Contains(idle.out.String(), contacted) {
		t.Errorf("the first process to end = %v, want exit 0 without a request:\n%s", idle.err, idle.out.String())
	}
	if _, err := os.Stat(filepath.Join(home, "control", "bundle.dsse.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a bundle was applied before Control answered: %v", err)
	}
	delete(running, idle)
	for c := range running {
		_ = c.release.Close()
	}
	worker := <-done
	if worker.err != nil || !strings.Contains(worker.out.String(), contacted) {
		t.Errorf("the other process = %v, want exit 0 after its requests:\n%s", worker.err, worker.out.String())
	}
	if got, err := os.ReadFile(filepath.Join(home, "control", "bundle.dsse.json")); err != nil || !bytes.Equal(got, bundletest.Vectors(t, "../..")["BV-01"].Envelope) {
		t.Errorf("the working process did not apply the bundle: %v", err)
	}
}

// TestSyncProcessLockHeld starts the built secruna sync while another process holds state/sync.lock: it exits 0 at
// once, before reading the enrolment or contacting Control, and writes no sync state. Two of the command lines are
// those of the hook's detached start (guard-runtime §2.6), so a sync that no longer accepts them fails here.
func TestSyncProcessLockHeld(t *testing.T) {
	bin := buildBinary(t)
	dir := t.TempDir()
	home := filepath.Join(dir, "secruna-home")
	if err := os.MkdirAll(filepath.Join(home, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	lock, err := fslock.Acquire(t.Context(), filepath.Join(home, "state", "sync.lock"), fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lock.Release() })
	for _, args := range [][]string{
		{"sync", "--home", home, "--reason", "manual"},
		{"sync", "--background", "--reason", "hook", "--home", home},
		{"sync", "--background", "--reason", "session_start", "--home", home},
	} {
		if got := runBinary(t, bin, dir, args...); got.code != 0 || got.stdout != "" || got.stderr != "" {
			t.Fatalf("second sync %v: %+v", args, got)
		}
	}
	if _, err := os.Stat(filepath.Join(home, "state", "sync.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the second sync wrote state: %v", err)
	}
	// Without the lock held the same home is not enrolled: the run does the work and refuses.
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
	if got := runBinary(t, bin, dir, "sync", "--home", home); got.code == 0 {
		t.Fatalf("sync of a home that is not enrolled: %+v", got)
	}
}
