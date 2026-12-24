// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package versions

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"time"
)

// maxOutput is the number of bytes of standard output kept from a run.
const maxOutput = 4096

// waitDelay bounds the wait for the output pipes after the program was
// killed, so that a child it left behind cannot hold the scan.
const waitDelay = 100 * time.Millisecond

// ErrNotStarted is wrapped by the error of a Runner that created no process,
// for example for a file that is not a program of this system.
var ErrNotStarted = errors.New("versions: the program could not be started")

// ExecRunner runs a program directly, without a shell: path is executed
// with the arguments as they are, the environment env only, standard input
// empty, standard error discarded and standard output cut at 4 KiB. The
// context's deadline kills it.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, path string, args, env []string) ([]byte, error) {
	cmd := command(ctx, path, env, args...)

	var out capped

	cmd.Stdout = &out

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotStarted, err)
	}

	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("versions: run: %w", err)
	}

	return out.buf, nil
}

// command builds the process of one run in the program's own directory, so
// that it does not start inside a scanned tree.
func command(ctx context.Context, path string, env []string, args ...string) *exec.Cmd {
	if len(args) == 0 {
		args = []string{"--version"}
	}

	cmd := exec.CommandContext(ctx, path, args...) //nolint:gosec // G204: path is absolute and passed the SEC-13 checks of locate; no shell

	cmd.Env = env
	cmd.Dir = filepath.Dir(path)
	cmd.WaitDelay = waitDelay

	return cmd
}

// capped keeps the first maxOutput bytes and discards the rest, so that the
// program is never blocked on a full pipe.
type capped struct{ buf []byte }

func (c *capped) Write(p []byte) (int, error) {
	if room := maxOutput - len(c.buf); room > 0 {
		c.buf = append(c.buf, p[:min(room, len(p))]...)
	}

	return len(p), nil
}
