// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/sign"
	"github.com/secruna/secruna/pkg/sign/keysets"
)

const entry = `id: SKB-2026-0001
kind: malicious
status: active
summary: Example malicious package advisory.
added: "2026-11-26"
source_urls: [https://acme.org/advisory]
match: [{type: package, ecosystem: npm, name: acme, affected: [{introduced: "1.0.16"}]}]
`

const advisory = `client: cursor
advisory_id: CVE-2025-12345
fixed_in: "1.3.9"
source_url: https://acme.org/advisory
severity: high
`

func inputs(e, a string) fstest.MapFS {
	return fstest.MapFS{
		"entries/SKB-2026-0001.yaml":            {Data: []byte(e)},
		"advisories/cursor/CVE-2025-12345.yaml": {Data: []byte(a)},
	}
}

func TestSchemaAndDeterminism(t *testing.T) {
	f := inputs(entry, advisory)
	f["entries/SKB-2025-0002.yaml"] = &fstest.MapFile{Data: []byte(strings.ReplaceAll(entry, "SKB-2026-0001", "SKB-2025-0002"))}
	a, err := assemble(t.Context(), f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := assemble(t.Context(), f)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(a), string(b)); diff != "" {
		t.Fatal(diff)
	}
	jcs, err := canon.Transform(a)
	if err != nil || !bytes.Equal(a, jcs) {
		t.Fatalf("not JCS: %v", err)
	}
	if err := schema.Validate(schema.FeedV1, a); err != nil {
		t.Fatal(err)
	}
	var doc struct{ Entries []struct{ ID string } }
	if err := json.Unmarshal(a, &doc); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{"SKB-2025-0002", "SKB-2026-0001"}, []string{doc.Entries[0].ID, doc.Entries[1].ID}); diff != "" {
		t.Fatal(diff)
	}
	published, err := os.ReadFile("../../../schemas/feed-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	embedded, ok := schema.Source(schema.FeedV1)
	if !ok || !bytes.Equal(published, embedded) {
		t.Fatal("validator differs from published schema")
	}
}

func TestRejectInvalidInput(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if payload, err := assemble(ctx, inputs(entry, advisory)); err == nil || payload != nil {
		t.Fatal("cancelled generation produced a payload")
	}
	cases := []struct{ name, entry, advisory string }{
		{"schema", strings.ReplaceAll(entry, "malicious", "unknown"), advisory},
		{"missing source", strings.ReplaceAll(entry, "source_urls: [https://acme.org/advisory]\n", ""), advisory},
		{"empty source", strings.ReplaceAll(entry, "https://acme.org/advisory", ""), advisory},
		{"private source", strings.ReplaceAll(entry, "acme.org", "127.0.0.1"), advisory},
		{"invalid source", strings.ReplaceAll(entry, "https://acme.org/advisory", "https://"), advisory},
		{"missing fixed", entry, strings.ReplaceAll(advisory, "fixed_in: \"1.3.9\"\n", "")},
		{"empty fixed", entry, strings.ReplaceAll(advisory, "1.3.9", "")},
		{"missing advisory source", entry, strings.ReplaceAll(advisory, "source_url: https://acme.org/advisory\n", "")},
		{"duplicate key", entry + "kind: vulnerable\n", advisory},
		{"second document", entry + "---\n{}\n", advisory},
		{"alias bomb", entry + "extra: &a [*a]\n", advisory},
		{"depth bomb", entry + "extra: " + strings.Repeat("[", 40) + "0" + strings.Repeat("]", 40), advisory},
		{"size bomb", entry + strings.Repeat(" ", 65537), advisory},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := assemble(t.Context(), inputs(tc.entry, tc.advisory))
			if err == nil || got != nil {
				t.Fatal("invalid input produced a payload")
			}
		})
	}
}

func TestSeedEnvelope(t *testing.T) {
	payload, err := assemble(t.Context(), os.DirFS("../../../feed"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Entries          []any
		ClientAdvisories []any `json:"client_advisories"`
	}
	if err := json.Unmarshal(payload, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Entries) != 1 || len(doc.ClientAdvisories) != 2 {
		t.Fatal("want exactly the three catalogue seeds")
	}
	generated, err := os.ReadFile("../../../internal/scan/feed/embedded/feed.gen.json")
	if err != nil || !bytes.Equal(payload, generated) {
		t.Fatalf("generated payload differs: %v", err)
	}
	if !keysets.TestKeys {
		if raw, err := seal(payload); err == nil || raw != nil {
			t.Fatal("signing without testkeys must refuse")
		}
		return
	}
	raw, err := seal(payload)
	if err != nil {
		t.Fatal(err)
	}
	env, err := sign.ParseEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := sign.EmbeddedFeedKeys()
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := keys.Verify(env)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(payload), string(got)); diff != "" {
		t.Fatal(diff)
	}
	generated, err = os.ReadFile("../../../internal/scan/feed/embedded/feed.gen.dsse.json")
	if err != nil || !bytes.Equal(raw, generated) {
		t.Fatalf("generated envelope differs: %v", err)
	}
}

// Pin generator checks separately from schema rejection of the same inputs.
func TestGeneratorValidation(t *testing.T) {
	const sourceError = "feed: source URLs required"
	const publicError = "feed: public source URL required"
	const advisoryError = "feed: advisory path, fixed_in and public source URL required"
	cases := []struct{ name, entry, advisory, want string }{
		{"missing source", strings.ReplaceAll(entry, "source_urls: [https://acme.org/advisory]\n", ""), advisory, sourceError},
		{"empty source", strings.ReplaceAll(entry, "https://acme.org/advisory", ""), advisory, sourceError},
		{"invalid source", strings.ReplaceAll(entry, "https://acme.org/advisory", "https://"), advisory, publicError},
		{"missing fixed", entry, strings.ReplaceAll(advisory, "fixed_in: \"1.3.9\"\n", ""), advisoryError},
		{"empty fixed", entry, strings.ReplaceAll(advisory, "1.3.9", ""), advisoryError},
		{"blank fixed", entry, strings.ReplaceAll(advisory, "1.3.9", " "), advisoryError},
		{"missing advisory source", entry, strings.ReplaceAll(advisory, "source_url: https://acme.org/advisory\n", ""), advisoryError},
		{"invalid advisory source", entry, strings.ReplaceAll(advisory, "https://acme.org/advisory", "https://"), advisoryError},
		{"private advisory source", entry, strings.ReplaceAll(advisory, "acme.org", "127.0.0.1"), advisoryError},
		{"private advisory host", entry, strings.ReplaceAll(advisory, "acme.org", "acme.local"), advisoryError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := assemble(t.Context(), inputs(tc.entry, tc.advisory))
			if got != nil || err == nil {
				t.Fatal("invalid input produced a payload")
			}
			if diff := cmp.Diff(tc.want, err.Error()); diff != "" {
				t.Fatal(diff)
			}
		})
	}
}

func TestPublicURL(t *testing.T) {
	for _, host := range []string{"acme.org", "feed.acme.org", "ACME.ORG", "acme-example.com", "example.com.acme.org"} {
		t.Run("accept/"+host, func(t *testing.T) {
			if !publicURL("https://" + host + "/advisory") {
				t.Fatal("public hostname rejected")
			}
		})
	}
	for _, host := range []string{
		"127.1", "10.1", "192.168.1", "0177.1", "0x7f.1", "127.0.0.1", "[::1]",
		"acme.example", "example", "acme.localdomain", "localdomain", "acme.lan", "lan",
		"home.arpa", "acme.home.arpa", "example.com", "example.net", "example.org",
		"acme.example.com", "acme.example.net", "acme.example.org", "EXAMPLE.COM",
		"acme.test", "acme.localhost", "acme.local", "acme.internal", "acme.invalid",
	} {
		t.Run("reject/"+host, func(t *testing.T) {
			source := "https://" + host + "/advisory"
			if publicURL(source) {
				t.Error("non-public hostname accepted")
			}
			for _, f := range []fstest.MapFS{
				inputs(strings.ReplaceAll(entry, "https://acme.org/advisory", source), advisory),
				inputs(entry, strings.ReplaceAll(advisory, "https://acme.org/advisory", source)),
			} {
				if payload, err := assemble(t.Context(), f); err == nil || payload != nil {
					t.Error("non-public source produced a payload")
				}
			}
		})
	}
}

func TestRejectUnexpectedFiles(t *testing.T) {
	for _, path := range []string{"entries/SKB-2026-0002", "advisories/cursor/CVE-2025-54321"} {
		for _, suffix := range []string{".yml", ".YAML", ".yaml.orig", ".txt", ""} {
			t.Run(path+suffix, func(t *testing.T) {
				f := inputs(entry, advisory)
				f[path+suffix] = &fstest.MapFile{Data: []byte("{}")}
				payload, err := assemble(t.Context(), f)
				if err == nil || payload != nil {
					t.Fatal("unexpected file silently omitted")
				}
				if diff := cmp.Diff("feed: unexpected input extension", err.Error()); diff != "" {
					t.Fatal(diff)
				}
			})
		}
	}
}
