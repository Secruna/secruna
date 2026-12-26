// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package egress

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Stopping a trace must end the traced command and everything it started, not
// only the tracer: a survivor could connect after the trace was judged. The
// stand-in tracer starts a child that holds a FIFO open. The FIFO ends when its
// last holder is gone, so the test needs no clock; a surviving child writes to
// it first and fails the test.
func TestTraceTeardown(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	fifo, tracer := filepath.Join(dir, "fifo"), filepath.Join(dir, "tracer")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nexec 3>'" + fifo + "'\n(sleep 5; echo survived >&3) &\necho ready >&3\nwait\n"
	if err := os.WriteFile(tracer, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out strings.Builder
	d := driver{binary: "/nonexistent", dir: dir, out: &out, tracer: tracer}
	stopped := make(chan error, 1)
	go func() {
		_, err := d.trace(ctx, invocation{args: []string{"version"}}, "")
		stopped <- err
	}()
	// Opening the FIFO waits for the tracer to open its end.
	f, err := os.Open(fifo)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	r := bufio.NewReader(f)
	if line, err := r.ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("tracer not ready: %q, %v", line, err)
	}
	cancel()
	rest, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(rest) != 0 {
		t.Errorf("a child of the traced command outlived the trace: %q", rest)
	}
	if err := <-stopped; !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "secruna version: stopped before it ended") {
		t.Errorf("got %v, want the stop of secruna version", err)
	}
	if out.Len() != 0 {
		t.Errorf("zero-connection line written: %s", out.String())
	}
}
