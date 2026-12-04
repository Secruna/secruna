// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// Without a file argument the command cannot run: exit code 2, never 0. The
// check itself is tested with a fixed clock in package securitytxt.
func TestCommandWithoutAFileFailsClosed(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	if code := run(t.Context(), nil, &stdout, &stderr); code != kit.ExitCannotRun {
		t.Errorf("run() = %d, want %d", code, kit.ExitCannotRun)
	}
}

// The command's clock is time.Now itself, not a fixed date: the CI and the
// scheduled checks rely on it to see the file expire. The test compares the
// functions and does not read the clock.
func TestCommandUsesTheRealClock(t *testing.T) {
	t.Parallel()

	got := env().Now
	if got == nil || reflect.ValueOf(got).Pointer() != reflect.ValueOf(time.Now).Pointer() {
		t.Error("env().Now is not time.Now")
	}
}

// A file that expired long ago fails through run(): exit code 1, whatever the
// date the test runs on.
func TestCommandRefusesAnExpiredFile(t *testing.T) {
	t.Parallel()

	name := filepath.Join(t.TempDir(), "security.txt")
	content := "Contact: mailto:security@example.com\n" +
		"Expires: 2000-01-01T00:00:00Z\n" +
		"Policy: https://example.com/SECURITY.md\n" +
		"Preferred-Languages: en\n" +
		"Canonical: https://example.com/.well-known/security.txt\n"

	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	code := run(t.Context(), []string{name}, &stdout, &stderr)
	if code != kit.ExitViolation || !strings.Contains(stdout.String(), "Expires is in the past") {
		t.Errorf("run() = %d, output %q; want %d and the past-date problem", code, stdout.String()+stderr.String(), kit.ExitViolation)
	}
}
