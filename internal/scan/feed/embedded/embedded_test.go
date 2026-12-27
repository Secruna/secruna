// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package embedded

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/sign/keysets"
)

// TestReleaseFeedCarriesNoTestSignature: the file that a build without the tag testkeys embeds is signed under
// release key ids only. The generated development feed is the negative control: its key id carries the marker.
func TestReleaseFeedCarriesNoTestSignature(t *testing.T) {
	t.Parallel()

	for file, wantMarked := range map[string]bool{"feed.dsse.json": false, "feed.gen.dsse.json": true} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var env struct {
			Signatures []struct {
				KeyID string `json:"keyid"`
			} `json:"signatures"`
		}
		if err := json.Unmarshal(data, &env); err != nil || len(env.Signatures) == 0 {
			t.Fatalf("%s: no readable signature (%v)", file, err)
		}
		for _, s := range env.Signatures {
			if s.KeyID == "" || strings.Contains(strings.ToLower(s.KeyID), "test") != wantMarked {
				t.Errorf("%s: signature key id %q, want the test marker: %v", file, s.KeyID, wantMarked)
			}
		}
	}
}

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
