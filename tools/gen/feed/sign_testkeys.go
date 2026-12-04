// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build testkeys

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"github.com/secruna/secruna/pkg/sign"
)

func seal(payload []byte) ([]byte, error) {
	// Public test seed; never a vendor credential.
	seed := sha256.Sum256([]byte("secruna-feed-TEST-ONLY-key-do-not-trust"))
	key := ed25519.NewKeyFromSeed(seed[:])
	pae := fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(sign.FeedPayloadType), sign.FeedPayloadType, len(payload), payload)
	raw, err := json.Marshal(map[string]any{
		"payloadType": sign.FeedPayloadType, "payload": payload,
		"signatures": []map[string]any{{"keyid": "secruna-feed-test", "sig": ed25519.Sign(key, pae)}},
	})
	if err != nil {
		return nil, fmt.Errorf("feed: encode envelope: %w", err)
	}
	env, err := sign.ParseEnvelope(raw)
	if err != nil {
		return nil, fmt.Errorf("feed: parse envelope: %w", err)
	}
	keys, err := sign.EmbeddedFeedKeys()
	if err != nil {
		return nil, fmt.Errorf("feed: load test keys: %w", err)
	}
	if _, _, err := keys.Verify(env); err != nil {
		return nil, fmt.Errorf("feed: verify envelope: %w", err)
	}
	return raw, nil
}
