// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// TestFeedKeysOutlive400Days (ADR 0022 decision 5, SEC-18): the release gate fails
// when an embedded feed signing key expires more than 400 days after the release date, passes at exactly 400
// days, and cannot run (never passes) without a date, without a key set, or with one that does not parse.
func TestFeedKeysOutlive400Days(t *testing.T) {
	t.Parallel()

	read := func(name string) string {
		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}

		return string(data)
	}

	for _, tc := range []struct {
		name, keySet string
		args         []string
		want         int
		out          string
	}{
		{"401 days", read("feed-keyset-401d.dsse.json"), []string{"-date", "2026-12-01"}, kit.ExitViolation, `"secruna-feed-2027a"`},
		{"400 days", read("feed-keyset-400d.dsse.json"), []string{"-date", "2026-12-01"}, kit.ExitClean, "1 feed key"},
		{"401 days, later release", read("feed-keyset-401d.dsse.json"), []string{"-date", "2026-12-02"}, kit.ExitClean, ""},
		{"no date", read("feed-keyset-401d.dsse.json"), nil, kit.ExitCannotRun, ""},
		{"bad date", read("feed-keyset-401d.dsse.json"), []string{"-date", "2026-13-01"}, kit.ExitCannotRun, ""},
		{"no embedded key set", "", []string{"-date", "2026-12-01"}, kit.ExitCannotRun, "no feed key set"},
		{"not an envelope", "{", []string{"-date", "2026-12-01"}, kit.ExitCannotRun, ""},
		{"payload not a key set", `{"payloadType":"x","payload":"e30=","signatures":[]}`, []string{"-date", "2026-12-01"}, kit.ExitCannotRun, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer
			if got := Main(t.Context(), tc.args, &stdout, &stderr, tc.keySet); got != tc.want {
				t.Errorf("Main = %d, want %d; stdout %q stderr %q", got, tc.want, stdout.String(), stderr.String())
			}

			if !strings.Contains(stdout.String()+stderr.String(), tc.out) {
				t.Errorf("output %q %q does not contain %q", stdout.String(), stderr.String(), tc.out)
			}
		})
	}
}
