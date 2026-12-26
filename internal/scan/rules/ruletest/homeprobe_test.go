// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/parse"
)

// TestHomeProbePaths: the probe of a case lists only paths below the logical
// home, spelled with slashes on every host. A path in a Windows form names
// no directory of the case, so its count is Unknown, never 0 (which a rule
// would read as "no work tree") and never the count of the home/ tree.
func TestHomeProbePaths(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, tree := range []string{"src/app-a", "src/app-b", "tools"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(tree), ".git"), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	unknown := parse.TrustProbe{Unknown: discover.ReasonTreeTruncated}
	probe := homeProbe(dir)
	for _, tc := range []struct {
		path string
		want parse.TrustProbe
	}{
		{fixtureHome, parse.TrustProbe{WorkTrees: 1}},
		{fixtureHome + "/src", parse.TrustProbe{WorkTrees: 2}},
		{fixtureHome + "/src/app-a", parse.TrustProbe{WorkTrees: 1, Self: true}},
		{`C:\Users\alice\src`, unknown},
		{`C:/Users/alice/src`, unknown},
		{`C:\home\alice\src`, unknown},
		{`C:/home/alice/src`, unknown},
		{`\home\alice\src`, unknown},
		{`\\server\share\src`, unknown},
		{`\\?\C:\home\alice\src`, unknown},
		{filepath.ToSlash(dir) + "/src", unknown}, // a real directory of the host
		{fixtureHome + "x/src", unknown},
		{fixtureHome + "/../bob", unknown},
	} {
		if d := cmp.Diff(tc.want, probe(t.Context(), tc.path)); d != "" {
			t.Errorf("probe of %q (-want +got):\n%s", tc.path, d)
		}
	}
}
