// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVersionPrintsTheBinaryName(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	if code := run([]string{"version"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("exit code = %d, want %d", code, exitOK)
	}

	if !strings.HasPrefix(stdout.String(), binaryName+" ") {
		t.Fatalf("stdout = %q, want prefix %q", stdout.String(), binaryName+" ")
	}

	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
}

// TestUnimplementedCommandsNeverSucceed is the fail-closed property of the
// placeholder: an invocation that does nothing must not exit with code 0.
func TestUnimplementedCommandsNeverSucceed(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{nil, {"scan"}, {"guard", "hook"}, {"version", "extra"}, {"api"}, {"--help"}} {
		var stdout, stderr bytes.Buffer

		if code := run(args, &stdout, &stderr); code != exitUsage {
			t.Errorf("run(%q) exit code = %d, want %d", args, code, exitUsage)
		}

		if stdout.Len() != 0 {
			t.Errorf("run(%q) wrote %q to stdout, want nothing", args, stdout.String())
		}
	}
}
