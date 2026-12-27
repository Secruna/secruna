// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/event"
)

// malformedBodies are damaged forms of a document that verifies: cut short, one byte changed at regular
// distances, extended, and bodies that are no envelope at all.
func malformedBodies(valid []byte) map[string][]byte {
	const parts = 12
	out := map[string][]byte{
		"empty": {}, "null": []byte("null"), "array": []byte("[]"), "empty object": []byte("{}"),
		"wrong member types": []byte(`{"payloadType":1,"payload":[],"signatures":{}}`),
		"no signature":       []byte(`{"payloadType":"","payload":"","signatures":[]}`),
		"not UTF-8":          {0xff, 0xfe, 0x00, '{', '}'},
		"deeply nested":      []byte(strings.Repeat("[", 100_000)),
		"trailing data":      append(bytes.Clone(valid), "{}"...),
		"twice":              append(bytes.Clone(valid), valid...),
	}
	for i := range parts {
		pos := (len(valid) - 1) * i / parts
		out[fmt.Sprintf("cut at %d", pos)] = valid[:pos]
		changed := bytes.Clone(valid)
		changed[pos] ^= 0x01
		out[fmt.Sprintf("changed at %d", pos)] = changed
	}
	return out
}

// TestSyncMalformedResponses answers the membership and the bundle fetch with damaged documents: each is refused
// with one guard.bundle.rejected, and the held documents and the policy hash stay as they were (SEC-42).
func TestSyncMalformedResponses(t *testing.T) {
	vs := syncVectors(t)
	membership, next := []byte(vs["BV-04"].Envelope), []byte(vs["BV-01"].Envelope)
	now := at(t, vs["BV-01"].Now)
	for _, doc := range []struct {
		name  string
		valid []byte
		serve func([]byte) func(string) reply
	}{
		{"membership", membership, func(b []byte) func(string) reply { return serveBoth(ok200(b), notModified()) }},
		{"bundle", next, func(b []byte) func(string) reply { return serveBoth(notModified(), ok200(b)) }},
	} {
		for name, body := range malformedBodies(doc.valid) {
			t.Run(doc.name+"/"+name, func(t *testing.T) {
				held := heldBundle(t, vs)
				h := newSyncHome(t, vs["BV-01"].KeySet, membership, held, `{"policy_hash":"`+zeroHash+`"}`)
				if err := h.sync("manual", now, doc.serve(body)); !errors.Is(err, ErrRejected) {
					t.Fatalf("Sync = %v, want ErrRejected", err)
				}
				if !bytes.Equal(h.file(membershipFile), membership) || !bytes.Equal(h.file(bundleFile), held) {
					t.Fatal("a refused document replaced a held one")
				}
				if len(h.logs) != 1 || h.logs[0].Type != string(event.TypeBundleRejected) || h.logs[0].Rejection == "" {
					t.Fatalf("events = %+v, want one guard.bundle.rejected", h.logs)
				}
				if s := h.state(); s.PolicyHash != zeroHash || s.LastError == nil || !strings.HasPrefix(*s.LastError, doc.name+" rejected: ") {
					t.Fatalf("sync.json = %+v", s)
				}
			})
		}
	}
}
