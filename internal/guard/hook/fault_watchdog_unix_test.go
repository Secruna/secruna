// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package hook

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// This process integration test stalls the actual filesystem lookup, before a
// trusted failure rule is available. Unit tests use injected deadline channels.
func TestWatchdogAnswersWhileFailureMetadataReadStalls(t *testing.T) {
	bin := pipelineBinary(t, "")
	f := newFaultInstall(t, bin, "observe", "unattended", "")
	path := filepath.Join(f.home, "state", "applied.json")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	// Opening a FIFO for reading without a writer never returns. The test only
	// creates this local fixture; no goroutine opens or releases its write side.
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "guard", "hook", "--client", "claude-code", "--event", "PreToolUse", "--home", f.home)
	cmd.Stdin = bytes.NewReader(f.payload(probeCommand))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	err := cmd.Run()
	elapsed := time.Since(start)
	if ctx.Err() != nil {
		t.Fatalf("watchdog waited for stalled metadata: %v", err)
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || stdout.Len() != 0 || stderr.String() != deadlineMessage() {
		t.Fatalf("stalled metadata: err=%v stdout=%q stderr=%q", err, stdout.String(), stderr.String())
	}
	t.Logf("stalled manifest: exit 2, exact fail-closed answer, process wall time %v", elapsed)
}
