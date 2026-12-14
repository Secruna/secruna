// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/schema"
)

// eventChainPattern is the chain_id pattern of the event schema, the one Control validates the upload
// envelope and every record against (guard-runtime §8.2 rule 2).
func eventChainPattern(t *testing.T) *regexp.Regexp {
	t.Helper()
	raw, ok := schema.Source("event-v1")
	if !ok {
		t.Fatal("event-v1 schema absent")
	}
	var s struct {
		Properties struct {
			ChainID struct {
				Pattern string `json:"pattern"`
			} `json:"chain_id"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &s); err != nil || s.Properties.ChainID.Pattern == "" {
		t.Fatalf("event-v1 has no chain_id pattern: %v", err)
	}
	return regexp.MustCompile(s.Properties.ChainID.Pattern)
}

// TestHomeChainIDMatchesEventSchema: the chain id every writer derives for a home is a UUIDv7 in the
// form of the event schema, is stable, and differs between homes.
func TestHomeChainIDMatchesEventSchema(t *testing.T) {
	pattern := eventChainPattern(t)
	for _, home := range []string{"/Users/alice/.secruna", `C:\Users\bob\.secruna`, "/home/c/.secruna", "x"} {
		id := HomeChainID(home)
		if !pattern.MatchString(id) {
			t.Errorf("HomeChainID(%q) = %q, not a chain_id of event-v1", home, id)
		}
		if !ValidChainID(id) {
			t.Errorf("ValidChainID refuses HomeChainID(%q) = %q", home, id)
		}
		if HomeChainID(home) != id {
			t.Errorf("HomeChainID(%q) is not stable", home)
		}
	}
	if HomeChainID("/a") == HomeChainID("/b") {
		t.Error("two homes share a chain id")
	}
}

// TestValidChainIDIsTheSchemaPattern: ValidChainID accepts and refuses exactly what the schema does,
// including the 32-hex form secruna 0.1.0 to 0.1.2 wrote from the CLI commands.
func TestValidChainIDIsTheSchemaPattern(t *testing.T) {
	pattern := eventChainPattern(t)
	sum := sha256.Sum256([]byte("/Users/alice/.secruna"))
	legacy := hex.EncodeToString(sum[:])[:32]
	for _, id := range []string{
		testChainID, legacy, "", "chain-1", "0190F3A2-7B1C-7D4E-8F00-0123456789AB",
		"0190f3a2-7b1c-4d4e-8f00-0123456789ab", "0190f3a2-7b1c-7d4e-cf00-0123456789ab",
		"0190f3a2-7b1c-7d4e-8f00-0123456789ab\n", HomeChainID("/h"),
	} {
		if got, want := ValidChainID(id), pattern.MatchString(id) && id[len(id)-1] != '\n'; got != want {
			t.Errorf("ValidChainID(%q) = %v, schema says %v", id, got, want)
		}
	}
}

// TestOpenRefusesChainIDOutsideSchema: a log never writes a chain id Control refuses.
func TestOpenRefusesChainIDOutsideSchema(t *testing.T) {
	sum := sha256.Sum256([]byte("/h"))
	for _, id := range []string{hex.EncodeToString(sum[:])[:32], "chain-1"} {
		_, err := Open(Config{Home: t.TempDir(), ChainID: id, Version: "0.1.0-test", Now: time.Now, NewID: func() string { return "evt_01jd7q3v2x9k8m4n6p0r5s7t1y" }})
		if err == nil {
			t.Errorf("Open accepted chain id %q", id)
		}
	}
}

// TestChainIDNormalisesLegacyHead: a head written by secruna 0.1.0 to 0.1.2 names the chain by the 32
// hex digits of SHA-256(home); the upload names it by the UUIDv7 form every writer now uses, which is
// the same chain (the same digest).
func TestChainIDNormalisesLegacyHead(t *testing.T) {
	home := t.TempDir()
	sum := sha256.Sum256([]byte(home))
	for _, legacy := range []string{
		hex.EncodeToString(sum[:])[:32],
		fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16]),
		HomeChainID(home),
	} {
		writeHead(t, home, legacy)
		got, err := ChainID(home)
		if err != nil || got != HomeChainID(home) {
			t.Errorf("ChainID with head %q = %q, %v; want %q", legacy, got, err, HomeChainID(home))
		}
	}
	writeHead(t, home, "chain-1")
	if got, err := ChainID(home); err == nil {
		t.Errorf("ChainID with an unreadable chain id = %q, want an error", got)
	}
}

func writeHead(t *testing.T, home, id string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(home, stateDir), 0o700); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(head{ChainID: id, Seq: 1, Hash: "sha256:" + hex.EncodeToString(make([]byte, 32)), File: "2026-12-13.jsonl"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, stateDir, headFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
}
