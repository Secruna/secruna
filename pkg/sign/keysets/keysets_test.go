// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package keysets

import (
	"os"
	"testing"
)

// SEC-7: a build without the tag testkeys embeds no key set; a build with the tag embeds exactly
// the two files under testkeys/ (tools/go test -tags testkeys ./pkg/sign/keysets).
func TestTestKeysAreEmbeddedOnlyWithTheTag(t *testing.T) {
	t.Parallel()

	if !TestKeys {
		for file, got := range map[string]string{"feed-root.json": FeedRoot(), "feed.dsse.json": FeedKeySet()} {
			want, err := os.ReadFile(file)
			if os.IsNotExist(err) && got == "" {
				continue
			}
			if err != nil || len(want) == 0 || got != string(want) {
				t.Fatalf("release embedding mismatch: %s", file)
			}
		}
		return
	}

	for file, got := range map[string]string{"testkeys/feed-root.json": FeedRoot(), "testkeys/feed.dsse.json": FeedKeySet()} {
		want, err := os.ReadFile(file)
		if err != nil || got != string(want) || got == "" {
			t.Errorf("%s: the embedded text is not the file (%v)", file, err)
		}
	}

	t.Log("tag testkeys: the two files under testkeys/ are embedded")
}
