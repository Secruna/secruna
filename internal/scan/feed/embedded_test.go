// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package feed_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/feed"
	releasefeed "github.com/secruna/secruna/internal/scan/feed/embedded"
	"github.com/secruna/secruna/pkg/sign"
	"github.com/secruna/secruna/pkg/sign/keysets"
)

func TestEmbeddedFeedVerifies(t *testing.T) {
	if keysets.TestKeys {
		t.Fatal("ceremony verification refuses testkeys build")
	}
	keys, err := sign.EmbeddedFeedKeys()
	_, rootErr := os.Stat("../../../pkg/sign/keysets/feed-root.json")
	_, certErr := os.Stat("../../../pkg/sign/keysets/feed.dsse.json")
	if errors.Is(err, sign.ErrNoEmbeddedKeys) && os.IsNotExist(rootErr) && os.IsNotExist(certErr) {
		s, _, loadErr := feed.Load(t.Context(), "", "2026-12-01")
		if loadErr != nil || s.StaleEvaluated() || len(releasefeed.Feed()) != 0 {
			t.Fatal("development fallback changed")
		}
		t.Log("NOT ASSESSED: owner material absent; development fallback verified")
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []struct {
		path string
		data []byte
	}{
		{"../../../pkg/sign/keysets/feed-root.json", []byte(keysets.FeedRoot())},
		{"../../../pkg/sign/keysets/feed.dsse.json", []byte(keysets.FeedKeySet())},
		{"embedded/feed.dsse.json", releasefeed.Feed()},
	} {
		disk, readErr := os.ReadFile(file.path)
		if readErr != nil || !bytes.Equal(disk, file.data) {
			t.Fatal("embedded ceremony material differs from public files")
		}
	}
	env, err := sign.ParseEnvelope(releasefeed.Feed())
	if err != nil {
		t.Fatal(err)
	}
	at, signer, err := keys.Check(env)
	if err != nil {
		t.Fatal(err)
	}
	if signer != "secruna-feed-"+at.Format("2006")+"a" {
		t.Fatal("embedded feed signer is not the ceremony signing key")
	}
	lock, err := os.ReadFile("../../../feed.lock")
	if err != nil || !strings.HasPrefix(string(lock), fmt.Sprintf("feed: sha256:%x\n", sha256.Sum256(releasefeed.Feed()))) {
		t.Fatal("feed lock does not bind the ceremony envelope")
	}
	s, diags, err := feed.Load(t.Context(), "", "2026-12-01")
	if err != nil || s.EntryCount() == 0 || !s.StaleEvaluated() {
		t.Fatalf("embedded feed not selected: %v, %v", err, diags)
	}
	t.Log("embedded feed signature, certification and schema verified")
}
