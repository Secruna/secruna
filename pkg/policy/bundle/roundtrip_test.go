// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package bundle

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/schema"
)

func generic(t *testing.T, doc []byte) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// roundTrip validates orig against its schema, decodes it into T with unknown members refused, builds it
// with build, and requires the result to validate, to be canonical, and to equal orig member for member.
func roundTrip[T any](t *testing.T, name string, orig []byte, build func(*T) ([]byte, error)) {
	t.Helper()
	if err := schema.Validate(name, orig); err != nil {
		t.Fatalf("%s: Validate(original) = %v", name, err)
	}
	v := decodeStrict[T](t, orig)
	out, err := build(v)
	if err != nil {
		t.Fatalf("%s: build: %v", name, err)
	}
	if err := schema.Validate(name, out); err != nil {
		t.Fatalf("%s: Validate(built) = %v", name, err)
	}
	if want, err := canon.Transform(orig); err != nil || !bytes.Equal(out, want) {
		t.Errorf("%s: built payload is not the canonical form of the example (%v)", name, err)
	}
	if !reflect.DeepEqual(generic(t, out), generic(t, orig)) {
		t.Errorf("%s: round trip changed the document:\n got %s\nwant %s", name, out, orig)
	}
}

// TestSchemaRoundTrip: the Go types and the schemas bundle-v1, membership-v1 and keyset-v1 agree on the design
// examples, and Build produces their canonical form.
func TestSchemaRoundTrip(t *testing.T) {
	t.Parallel()
	roundTrip(t, "bundle-v1", readFile(t, examplesDir+"bundle.json"), BuildBundle)
	roundTrip(t, "membership-v1", readFile(t, examplesDir+"membership.json"), BuildMembership)
	roundTrip(t, "keyset-v1", readFile(t, examplesDir+"test-keyset.json"), BuildKeySet)

	m := exampleMembership(t)
	m.KeySet = json.RawMessage(`{"payloadType":"application/vnd.secruna.keyset.v1+json","payload":"e30=","signatures":[]}`)
	m.Settings.EmergencyBlockedUntil = "2026-11-22T18:00:00.000Z"
	m.UserDisplay = nil
	roundTrip(t, "membership-v1", mustCanon(t, m), BuildMembership)
	m.UserDisplay = ptr("")
	withEmpty := mustCanon(t, m)
	if !bytes.Contains(withEmpty, []byte(`"user_display":""`)) {
		t.Errorf("an empty user_display is not written: %s", withEmpty)
	}
	roundTrip(t, "membership-v1", withEmpty, BuildMembership)

	b := exampleBundle(t)
	b.RollbackOf = ptr(int64(11))
	b.ID = ""
	roundTrip(t, "bundle-v1", mustCanon(t, b), BuildBundle)
}

// TestSchemasRefuseUnknownMembers (SEC-9): one extra member per document type is refused by the schema and by
// the Build functions.
func TestSchemasRefuseUnknownMembers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, file string }{
		{"bundle-v1", "bundle.json"}, {"membership-v1", "membership.json"}, {"keyset-v1", "test-keyset.json"},
	} {
		doc := readFile(t, examplesDir+tc.file)
		if err := schema.Validate(tc.name, doc); err != nil {
			t.Fatalf("%s: the example does not validate: %v", tc.name, err)
		}
		extra := []byte(strings.Replace(string(doc), "{", `{"unexpected": 1,`, 1))
		if err := schema.Validate(tc.name, extra); err == nil {
			t.Errorf("%s: a document with an unknown member validates", tc.name)
		}
	}
	b := exampleBundle(t)
	b.Rollout[0].Mode = "audit"
	if _, err := BuildBundle(b); !errors.Is(err, ErrInvalid) {
		t.Errorf("BuildBundle with an unknown mode: %v, want ErrInvalid", err)
	}
}

func TestEnforcementSettingsRoundTrip(t *testing.T) {
	roundTrip(t, "membership-v1", readFile(t, "testdata/membership-enforced.json"), BuildMembership)
	for _, settings := range []string{`"scan_upload":"user_choice","guard_required":false,`, `"scan_upload":"enforced","guard_required":true,`, ``} {
		raw := bytes.Replace(readFile(t, examplesDir+"membership.json"), []byte(`"settings": {`), []byte(`"settings": {`+settings), 1)
		var m Membership
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		out, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(generic(t, out), generic(t, raw)) {
			t.Errorf("settings lost in round trip: %s", settings)
		}
		roundTrip(t, "membership-v1", raw, BuildMembership)
	}
}
