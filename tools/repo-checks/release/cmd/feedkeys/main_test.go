// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"testing"

	"github.com/secruna/secruna/pkg/sign/keysets"
	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// The command never passes without a release date. A build that embeds no feed key set cannot run either (exit
// code 2, never 0). A build that embeds one is assessed against it: every key outlives 400 days from a release
// date long before its validity, and none from a date long after it. The gate itself is tested with fixtures in
// package release.
func TestCommandFailsClosed(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), nil, &stdout, &stderr); code != kit.ExitCannotRun {
		t.Errorf("run() without -date = %d, want %d", code, kit.ExitCannotRun)
	}

	if keysets.FeedKeySet() == "" {
		if code := run(t.Context(), []string{"-date", "2026-12-01"}, &stdout, &stderr); code != kit.ExitCannotRun {
			t.Errorf("run() without an embedded key set = %d, want %d", code, kit.ExitCannotRun)
		}

		return
	}

	for _, tc := range []struct {
		date string
		want int
	}{
		{"2000-01-01", kit.ExitViolation},
		{"2999-01-01", kit.ExitClean},
	} {
		if code := run(t.Context(), []string{"-date", tc.date}, &stdout, &stderr); code != tc.want {
			t.Errorf("run(-date %s) on the embedded key set = %d, want %d", tc.date, code, tc.want)
		}
	}
}
