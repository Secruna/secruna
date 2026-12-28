// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package keysets

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

type keyEntry struct {
	KeyID     string `json:"kid"`
	PublicKey string `json:"public_key"`
}

// keysOf returns the keys of a committed key set file: a bare key set, or the DSSE envelope of one.
func keysOf(t *testing.T, file string) []keyEntry {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Payload []byte     `json:"payload"`
		Keys    []keyEntry `json:"keys"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	if doc.Payload != nil {
		if err := json.Unmarshal(doc.Payload, &doc); err != nil {
			t.Fatalf("%s: payload: %v", file, err)
		}
	}
	if len(doc.Keys) == 0 {
		t.Fatalf("%s lists no key", file)
	}
	return doc.Keys
}

// checkReleaseKey refuses a key whose id carries the marker "test", and a public key of testkeys/ under any id.
func checkReleaseKey(k keyEntry, testKeys map[string]bool) error {
	switch {
	case k.KeyID == "" || k.PublicKey == "":
		return fmt.Errorf("key %q lacks an id or a public key", k.KeyID)
	case strings.Contains(strings.ToLower(k.KeyID), "test"):
		return fmt.Errorf("key id %q carries the test marker", k.KeyID)
	case testKeys[k.PublicKey]:
		return fmt.Errorf("key %q is a key of testkeys/", k.KeyID)
	}
	return nil
}

// TestReleaseFilesHoldNoTestKey: the files that a build without the tag testkeys embeds list no test key, so a
// copy of a file under testkeys/ cannot be committed as release material, with its key id or a new one (SEC-7).
func TestReleaseFilesHoldNoTestKey(t *testing.T) {
	t.Parallel()

	testKeys := map[string]bool{}
	for _, file := range []string{"testkeys/feed-root.json", "testkeys/feed.dsse.json"} {
		for _, k := range keysOf(t, file) {
			testKeys[k.PublicKey] = true
			// Negative control: the check refuses each test key by its id alone and by its public key alone.
			if checkReleaseKey(k, nil) == nil {
				t.Errorf("%s: test key id %q accepted as a release key", file, k.KeyID)
			}
			k.KeyID = "secruna-feed-2026a"
			if checkReleaseKey(k, testKeys) == nil {
				t.Errorf("%s: renamed test key accepted as a release key", file)
			}
		}
	}

	for _, file := range []string{"feed-root.json", "feed.dsse.json"} {
		for _, k := range keysOf(t, file) {
			if err := checkReleaseKey(k, testKeys); err != nil {
				t.Errorf("%s: %v", file, err)
			}
		}
	}
}

// SEC-7: a build without the tag testkeys embeds the two release files, which hold no test key
// (TestReleaseFilesHoldNoTestKey); a build with the tag embeds exactly the two files under testkeys/
// (tools/go test -tags testkeys ./pkg/sign/keysets).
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
