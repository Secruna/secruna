// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/canon"
)

const actionExamplesDir = "../../docs/examples/classification/actions"

// generic decodes a JSON document into the JSON data model, numbers kept as
// written, so that two documents compare by value and not by bytes.
func generic(t *testing.T, doc []byte) any {
	t.Helper()

	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()

	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("decode: %v", err)
	}

	return v
}

// roundTrip validates orig against the schema name, decodes it into T with
// unknown members refused (every member of the example is modelled), encodes
// it again, validates the result and requires it to equal orig member for
// member.
func roundTrip[T any](t *testing.T, name string, orig []byte) {
	t.Helper()

	if err := Validate(name, orig); err != nil {
		t.Fatalf("Validate(original) = %v, want nil", err)
	}

	dec := json.NewDecoder(bytes.NewReader(orig))
	dec.DisallowUnknownFields()

	var v T
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("decode into %T: %v", v, err)
	}

	out, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %T: %v", v, err)
	}

	if err := Validate(name, out); err != nil {
		t.Fatalf("Validate(round trip) = %v, want nil", err)
	}

	if !reflect.DeepEqual(generic(t, out), generic(t, orig)) {
		t.Errorf("round trip changed the record:\n got %s\nwant %s", out, orig)
	}
}

// TestGuardRoundTrip: the Go types of the event, key-set, decision and action
// records and their schemas agree on the design examples.
func TestGuardRoundTrip(t *testing.T) {
	t.Parallel()

	lines := bytes.Split(bytes.TrimSuffix(readFile(t, guardExamplesDir+"/events-2026-11-22.jsonl"), []byte("\n")), []byte("\n"))
	if len(lines) != 13 {
		t.Fatalf("events-2026-11-22.jsonl holds %d records, want 13", len(lines))
	}

	// Record 11 of the design file is not JSON: its local.args_redacted string
	// ends after `\"file_path\":\"~"` without the escaped closing quote. The
	// test uses testdata/event-seq-11.json, the same line with that quote
	// restored; local is outside the hash, so the chain is unchanged. When the
	// design file is repaired this check fails and the copy goes.
	if json.Valid(lines[10]) {
		t.Fatal("record 11 of events-2026-11-22.jsonl is valid JSON now; drop testdata/event-seq-11.json")
	}

	lines[10] = bytes.TrimSuffix(readFile(t, "testdata/event-seq-11.json"), []byte("\n"))

	for i, line := range lines {
		t.Run("event/seq-"+strconv.Itoa(i+1), func(t *testing.T) {
			t.Parallel()
			roundTrip[Event](t, EventV1, line)
		})
	}

	t.Run("keyset/test-keyset.json", func(t *testing.T) {
		t.Parallel()
		roundTrip[Keyset](t, KeysetV1, readFile(t, bundleExamplesDir+"/test-keyset.json"))
	})

	decisions := glob(t, policyExamplesDir+"/decision-*.json")
	if len(decisions) != 4 {
		t.Fatalf("found %d decision examples, want 4", len(decisions))
	}

	for _, file := range decisions {
		t.Run("decision/"+filepath.Base(file), func(t *testing.T) {
			t.Parallel()
			roundTrip[Decision](t, DecisionV1, readFile(t, file))
		})
	}

	actions := glob(t, actionExamplesDir+"/*.json")
	if len(actions) != 9 {
		t.Fatalf("found %d action examples, want 9", len(actions))
	}

	for _, file := range actions {
		t.Run("action/"+filepath.Base(file), func(t *testing.T) {
			t.Parallel()

			doc := readFile(t, file)
			// The design examples use the literal "~" for absolute paths.
			// Repair that placeholder in memory before decoding into Action,
			// so both the independent input and the encoded Go value must
			// satisfy action-v1. Fingerprint semantics are outside this test.
			doc = bytes.ReplaceAll(doc, []byte(`"~"`), []byte(`"/home/Alice"`))
			roundTrip[Action](t, ActionV1, doc)
		})
	}
}

// TestEventSeq11Fixture: testdata/event-seq-11.json is record 11 of the
// design file with exactly one character inserted (the backslash before the
// closing quote of local.args_redacted), its hash still verifies, and record
// 12 still chains to it. Any other edit of the fixture fails here.
func TestEventSeq11Fixture(t *testing.T) {
	t.Parallel()

	lines := bytes.Split(bytes.TrimSuffix(readFile(t, guardExamplesDir+"/events-2026-11-22.jsonl"), []byte("\n")), []byte("\n"))
	if len(lines) != 13 {
		t.Fatalf("events-2026-11-22.jsonl holds %d records, want 13", len(lines))
	}

	design := lines[10]
	fixture := bytes.TrimSuffix(readFile(t, "testdata/event-seq-11.json"), []byte("\n"))

	broken, repaired := []byte(`\"~"}`), []byte(`\"~\"}`)
	if n := bytes.Count(design, broken); n != 1 {
		t.Fatalf("design record 11 holds %q %d times, want 1", broken, n)
	}

	if want := bytes.Replace(design, broken, repaired, 1); !bytes.Equal(fixture, want) {
		t.Fatalf("fixture differs from design record 11 by more than the restored backslash:\n got %s\nwant %s", fixture, want)
	}

	var rec, next map[string]any
	if err := json.Unmarshal(fixture, &rec); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}

	if err := json.Unmarshal(lines[11], &next); err != nil {
		t.Fatalf("decode record 12: %v", err)
	}

	hash := rec["hash"]
	delete(rec, "hash")
	delete(rec, "local") // guard-runtime: hash over the record without hash and local

	canonical, err := canon.Marshal(rec)
	if err != nil {
		t.Fatalf("canon.Marshal: %v", err)
	}

	sum := sha256.Sum256(canonical)
	if got := "sha256:" + hex.EncodeToString(sum[:]); got != hash {
		t.Errorf("recomputed hash = %s, record says %v", got, hash)
	}

	if next["prev_hash"] != hash {
		t.Errorf("record 12 prev_hash = %v, want %v", next["prev_hash"], hash)
	}
}

// secretRecord returns record 1 of the design file with one secret whose
// members are given.
func secretRecord(t *testing.T, secret map[string]any) []byte {
	t.Helper()

	first, _, _ := bytes.Cut(readFile(t, guardExamplesDir+"/events-2026-11-22.jsonl"), []byte("\n"))

	var rec map[string]any
	if err := json.Unmarshal(first, &rec); err != nil {
		t.Fatalf("decode record 1: %v", err)
	}

	rec["secrets"] = []any{secret}

	doc, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	return doc
}

// TestEventSecretFingerprintRefused: event-v1 refuses a record whose secret
// carries a fingerprint, at /secrets/0/fingerprint.
func TestEventSecretFingerprintRefused(t *testing.T) {
	t.Parallel()

	clean := secretRecord(t, map[string]any{"pattern": "github_token", "where": "command"})
	if err := Validate(EventV1, clean); err != nil {
		t.Fatalf("Validate(secret without fingerprint) = %v, want nil", err)
	}

	leaked := secretRecord(t, map[string]any{
		"pattern": "github_token", "where": "command", "fingerprint": "sha256:" + strings.Repeat("0", 64),
	})

	var verr *ValidationError
	if err := Validate(EventV1, leaked); !errors.As(err, &verr) {
		t.Fatalf("Validate(secret with fingerprint) = %v, want *ValidationError", err)
	}

	want := Problem{Pointer: "/secrets/0/fingerprint", Keyword: "additionalProperties"}
	if !slices.Contains(verr.Problems, want) {
		t.Errorf("problems = %+v, want to contain %+v", verr.Problems, want)
	}
}

// TestEventCannotCarrySecretFingerprint: the Event type has no member for the
// fingerprint of a secret, so a writer that does not validate cannot log one.
func TestEventCannotCarrySecretFingerprint(t *testing.T) {
	t.Parallel()

	var ev Event
	if err := json.Unmarshal(secretRecord(t, map[string]any{
		"pattern": "github_token", "where": "command", "fingerprint": "sha256:" + strings.Repeat("0", 64),
	}), &ev); err != nil {
		t.Fatalf("decode: %v", err)
	}

	out, err := json.Marshal(ev.Secrets)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	if want := `[{"pattern":"github_token","where":"command"}]`; string(out) != want {
		t.Errorf("secrets of the event = %s, want %s", out, want)
	}
}
