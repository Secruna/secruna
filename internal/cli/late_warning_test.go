// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"strings"
	"testing"
)

// TestLateRedactionWarnedOnce: a late redaction of a scan is one warning of
// the command on the standard error stream, not a second one of the writer
// behind it, and --quiet silences it like every other warning.
func TestLateRedactionWarnedOnce(t *testing.T) {
	bin := buildBinary(t)
	fx := materialiseCorpus(t, redactionNegative, t.TempDir())
	args := []string{"scan", "--scope", "all", "--deterministic", "--output", "json"}

	got := runCorpusScan(t, bin, fx, append(args, fx.repo)...)
	if got.code != 0 && got.code != 1 {
		t.Fatalf("scan: exit code %d", got.code)
	}

	replaced, warned := strings.Count(got.stdout, "<redacted:"), 0

	for line := range strings.Lines(got.stderr) {
		if !strings.Contains(line, lateCode) {
			continue
		}

		warned++

		if !strings.HasPrefix(line, "secruna scan: warning: "+lateCode+": ") {
			t.Errorf("a late redaction is reported outside the warnings of the command: %q", line)
		}
	}

	if warned == 0 || warned > replaced {
		t.Errorf("%d warnings %s for %d replaced spans in the output", warned, lateCode, replaced)
	}

	quiet := runCorpusScan(t, bin, fx, append(args, "--quiet", fx.repo)...)
	if quiet.code != got.code || strings.Contains(quiet.stderr, lateCode) {
		t.Errorf("--quiet: exit code %d, want %d; %s on the standard error stream: %t", quiet.code, got.code, lateCode, strings.Contains(quiet.stderr, lateCode))
	}
}
