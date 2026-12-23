// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package embedded

import (
	"os"
	"testing"

	"github.com/secruna/secruna/pkg/sign/keysets"
)

// TestFeedOnlyWithTheTag: a build with the tag testkeys embeds the copy of
// the generated feed, signed with the test key; a build without it embeds the release feed, or no feed while
// it embeds no release key set.
func TestFeedOnlyWithTheTag(t *testing.T) {
	t.Parallel()

	if !keysets.TestKeys && keysets.FeedRoot() == "" {
		if Feed() != nil {
			t.Errorf("a build without the tag testkeys embeds %d bytes of feed, want none", len(Feed()))
		}

		return
	}

	file := "feed.gen.dsse.json"
	if !keysets.TestKeys {
		file = "feed.dsse.json"
	}
	want, err := os.ReadFile(file)
	if err != nil || string(Feed()) != string(want) || len(want) == 0 {
		t.Errorf("the embedded feed is not %s (%v)", file, err)
	}
}
