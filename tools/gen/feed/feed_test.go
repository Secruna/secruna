// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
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

// reversed lists every directory in reverse order, so that only the sort of the generator orders the payload.
type reversed struct{ fstest.MapFS }

func (r reversed) ReadDir(name string) ([]fs.DirEntry, error) {
	list, err := r.MapFS.ReadDir(name)
	slices.Reverse(list)
	return list, err
}

func TestSortIgnoresDirectoryOrder(t *testing.T) {
	f := inputs(entry, advisory)
	f["entries/SKB-2025-0002.yaml"] = &fstest.MapFile{Data: []byte(strings.ReplaceAll(entry, "SKB-2026-0001", "SKB-2025-0002"))}
	f["advisories/cursor/CVE-2025-12344.yaml"] = &fstest.MapFile{Data: []byte(strings.ReplaceAll(advisory, "12345", "12344"))}
	f["advisories/claude-code/CVE-2025-12346.yaml"] = &fstest.MapFile{
		Data: []byte(strings.NewReplacer("cursor", "claude-code", "12345", "12346").Replace(advisory)),
	}
	payload, err := assemble(t.Context(), reversed{f})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Entries    []struct{ ID string }
		Advisories []struct {
			Client string
			ID     string `json:"advisory_id"`
		} `json:"client_advisories"`
	}
	if err := json.Unmarshal(payload, &doc); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range doc.Entries {
		got = append(got, e.ID)
	}
	for _, a := range doc.Advisories {
		got = append(got, a.Client+"/"+a.ID)
	}
	want := []string{
		"SKB-2025-0002", "SKB-2026-0001",
		"claude-code/CVE-2025-12346", "cursor/CVE-2025-12344", "cursor/CVE-2025-12345",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatal(diff)
	}
	ordered, err := assemble(t.Context(), f)
	if err != nil || !bytes.Equal(ordered, payload) {
		t.Fatalf("the payload depends on the directory order: %v", err)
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
	verifyCommittedEnvelope(t, payload)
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

// verifyCommittedEnvelope checks the committed envelope in every build: the public test keys are read from
// their files, because only a build with the tag testkeys embeds them.
func verifyCommittedEnvelope(t *testing.T, payload []byte) {
	t.Helper()
	read := func(name string) []byte {
		data, err := os.ReadFile("../../../" + name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	root, err := sign.ParseKeySet(read("pkg/sign/keysets/testkeys/feed-root.json"))
	if err != nil {
		t.Fatal(err)
	}
	keySet, err := sign.ParseEnvelope(read("pkg/sign/keysets/testkeys/feed.dsse.json"))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := sign.CertifyFeedKeys(root, keySet)
	if err != nil {
		t.Fatal(err)
	}
	env, err := sign.ParseEnvelope(read("internal/scan/feed/embedded/feed.gen.dsse.json"))
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := keys.Verify(env)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(payload), string(got)); diff != "" {
		t.Fatalf("committed envelope is out of date, run make gen-feed:\n%s", diff)
	}
}

// TestGeneratedTargetComparesTheFeed: "make generated" regenerates the feed and compares both committed files.
func TestGeneratedTargetComparesTheFeed(t *testing.T) {
	data, err := os.ReadFile("../../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	// rule returns the prerequisites and the recipe of the only rule for target.
	rule := func(target string) (prerequisites, recipe []string) {
		at := -1
		for i, line := range lines {
			if !strings.HasPrefix(line, target+":") {
				continue
			}
			if at >= 0 {
				t.Fatalf("more than one rule for %s", target)
			}
			at = i
		}
		if at < 0 {
			t.Fatalf("no rule for %s", target)
		}
		head, _, _ := strings.Cut(strings.TrimPrefix(lines[at], target+":"), "#")
		for _, line := range lines[at+1:] {
			if !strings.HasPrefix(line, "\t") {
				break
			}
			recipe = append(recipe, strings.TrimSpace(line))
		}
		return strings.Fields(head), recipe
	}
	if prerequisites, _ := rule("generated"); !slices.Contains(prerequisites, "generated-feed") {
		t.Errorf("generated depends on %q, want generated-feed among them", prerequisites)
	}
	prerequisites, recipe := rule("generated-feed")
	if !slices.Contains(prerequisites, "gen-feed") {
		t.Errorf("generated-feed depends on %q, want gen-feed among them", prerequisites)
	}
	want := []string{"@git diff --exit-code -- internal/scan/feed/embedded/feed.gen.json internal/scan/feed/embedded/feed.gen.dsse.json"}
	if diff := cmp.Diff(want, recipe); diff != "" {
		t.Error(diff)
	}
}

// TestSeedSourcesAreListed: the README lists every seed with the source it was taken from, and nothing else.
func TestSeedSourcesAreListed(t *testing.T) {
	payload, err := assemble(t.Context(), os.DirFS("../../../feed"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Entries []struct {
			ID      string
			Sources []string `json:"source_urls"`
		}
		Advisories []struct {
			ID     string `json:"advisory_id"`
			Source string `json:"source_url"`
		} `json:"client_advisories"`
	}
	if err := json.Unmarshal(payload, &doc); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, e := range doc.Entries {
		for _, source := range e.Sources {
			want = append(want, "| "+e.ID+" | <"+source+"> |")
		}
	}
	for _, a := range doc.Advisories {
		want = append(want, "| "+a.ID+" | <"+a.Source+"> |")
	}
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for line := range strings.Lines(string(readme)) {
		if strings.HasPrefix(line, "| ") && strings.Contains(line, "<https://") {
			got = append(got, strings.TrimSpace(line))
		}
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatal(diff)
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

// limited counts the files that the generator opens and cancels the run when it opens the second one.
type limited struct {
	fstest.MapFS
	opened *int
	cancel context.CancelFunc
}

func (l limited) Open(name string) (fs.File, error) {
	if strings.HasSuffix(name, ".yaml") {
		if *l.opened++; *l.opened == 2 {
			l.cancel()
		}
	}
	return l.MapFS.Open(name)
}

func TestCancelledDuringTheWalk(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f := inputs(entry, advisory)
	f["entries/SKB-2026-0002.yaml"] = &fstest.MapFile{Data: []byte(strings.ReplaceAll(entry, "SKB-2026-0001", "SKB-2026-0002"))}
	opened := 0
	payload, err := assemble(ctx, limited{f, &opened, cancel})
	if !errors.Is(err, context.Canceled) || payload != nil {
		t.Fatalf("got %d bytes and error %v, want a cancellation", len(payload), err)
	}
	if opened != 2 {
		t.Fatalf("opened %d files, want the walk to stop after 2", opened)
	}
}

func TestInputLimits(t *testing.T) {
	many := fstest.MapFS{}
	for i := range 1001 {
		id := fmt.Sprintf("SKB-2026-%04d", i)
		many["entries/"+id+".yaml"] = &fstest.MapFile{Data: []byte(strings.ReplaceAll(entry, "SKB-2026-0001", id))}
	}
	directories := inputs(entry, advisory)
	for i := range 4096 {
		directories[fmt.Sprintf("entries/%04d", i)] = &fstest.MapFile{Mode: fs.ModeDir}
	}
	link := inputs(entry, advisory)
	link["entries/SKB-2026-0002.yaml"] = &fstest.MapFile{Data: []byte("SKB-2026-0001.yaml"), Mode: fs.ModeSymlink}
	for _, tc := range []struct {
		name  string
		files fstest.MapFS
		want  string
	}{
		{"entries", many, "feed: too many entries"},
		{"directories", directories, "feed: directory limit or non-regular input"},
		{"symbolic link", link, "feed: directory limit or non-regular input"},
		{"no entries", fstest.MapFS{}, "feed: no entries"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := assemble(t.Context(), tc.files)
			if err == nil || payload != nil {
				t.Fatal("input beyond a limit produced a payload")
			}
			if diff := cmp.Diff(tc.want, err.Error()); diff != "" {
				t.Fatal(diff)
			}
		})
	}
}

// names lists a directory, so that a test sees temporary files that were left behind.
func names(t *testing.T, dir string) []string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range list {
		got = append(got, e.Name())
	}
	return got
}

func TestWriteOutputsReplacesBoth(t *testing.T) {
	dir := t.TempDir()
	for _, version := range []string{"old", "new"} {
		if err := writeOutputs(dir, []byte(version+" payload"), []byte(version+" envelope")); err != nil {
			t.Fatal(err)
		}
	}
	if diff := cmp.Diff([]string{envelopeFile, payloadFile}, names(t, dir)); diff != "" {
		t.Fatal(diff)
	}
	for name, want := range map[string]string{payloadFile: "new payload", envelopeFile: "new envelope"} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(got) != want {
			t.Errorf("%s holds %q (%v), want %q", name, got, err, want)
		}
	}
}

// TestWriteOutputsLeavesNoMismatchedPair: the envelope cannot be replaced, so the new payload must not stay
// beside the old envelope.
func TestWriteOutputsLeavesNoMismatchedPair(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, payloadFile), []byte("old payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A directory in the place of the envelope makes its replacement fail for every user.
	if err := os.MkdirAll(filepath.Join(dir, envelopeFile, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeOutputs(dir, []byte("new payload"), []byte("new envelope")); err == nil {
		t.Fatal("a failed write was not reported")
	}
	if diff := cmp.Diff([]string{envelopeFile}, names(t, dir)); diff != "" {
		t.Fatal(diff)
	}
}

func TestWriteOutputsReportsAMissingDirectory(t *testing.T) {
	if err := writeOutputs(filepath.Join(t.TempDir(), "absent"), []byte("p"), []byte("e")); err == nil {
		t.Fatal("a failed write was not reported")
	}
}

// TestGenerateChecksTheReplacedFeed: the generated payload is compared with the one it replaces, so that a change
// without a new version, a version that goes back and a deleted entry are refused before anything is written.
func TestGenerateChecksTheReplacedFeed(t *testing.T) {
	const absent = "\x00absent"
	files := inputs(entry, advisory)
	current, err := assemble(t.Context(), files)
	if err != nil {
		t.Fatal(err)
	}
	// previous returns the current payload after edit.
	previous := func(edit func(doc map[string]any)) string {
		var doc map[string]any
		if err := json.Unmarshal(current, &doc); err != nil {
			t.Fatal(err)
		}
		edit(doc)
		data, err := canon.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	// extra appends a copy of the first item of list with another identifier.
	extra := func(doc map[string]any, list, key, id string) {
		items := doc[list].([]any)
		item := map[string]any{}
		for k, v := range items[0].(map[string]any) {
			item[k] = v
		}
		item[key] = id
		doc[list] = append(items, item)
	}
	const (
		versionError = "feed: content changed without a higher feed_version"
		dateError    = "feed: published_at is earlier than in the replaced feed"
		removedError = "feed: an entry was removed; withdraw it with status: withdrawn"
		invalidError = "feed: replaced payload is absent or invalid; restore the committed file"
	)
	for _, tc := range []struct{ name, previous, want string }{
		{"unchanged", string(current), ""},
		{"older version", previous(func(d map[string]any) { d["feed_version"] = feedVersion - 1 }), ""},
		{"new entry", previous(func(d map[string]any) { d["feed_version"] = feedVersion - 1; d["entries"] = []any{} }), ""},
		{"changed entry", previous(func(d map[string]any) {
			d["feed_version"] = feedVersion - 1
			d["entries"].([]any)[0].(map[string]any)["status"] = "withdrawn"
		}), ""},
		// The format has no withdrawn state for an advisory: removing it is the only way to take it back.
		{"removed advisory", previous(func(d map[string]any) {
			d["feed_version"] = feedVersion - 1
			extra(d, "client_advisories", "advisory_id", "CVE-2025-12340")
		}), ""},
		{"removed entry", previous(func(d map[string]any) {
			d["feed_version"] = feedVersion - 1
			extra(d, "entries", "id", "SKB-2024-0001")
		}), removedError},
		{"same version", previous(func(d map[string]any) {
			d["entries"].([]any)[0].(map[string]any)["status"] = "withdrawn"
		}), versionError},
		{"higher version", previous(func(d map[string]any) { d["feed_version"] = feedVersion + 1 }), versionError},
		{"later date", previous(func(d map[string]any) {
			d["feed_version"] = feedVersion - 1
			d["published_at"] = "2999-01-01T00:00:00.000Z"
		}), dateError},
		{"absent", absent, invalidError},
		{"empty", "", invalidError},
		{"not JSON", "{", invalidError},
		{"other schema", previous(func(d map[string]any) { d["schema"] = "secruna.feed/v2" }), invalidError},
		{"oversized", string(current) + strings.Repeat(" ", 5<<20), invalidError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			if err := os.CopyFS("feed", files); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(outputDir, 0o700); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(outputDir, payloadFile)
			if tc.previous != absent {
				if err := os.WriteFile(target, []byte(tc.previous), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			err := generate(t.Context(), &bytes.Buffer{})
			if tc.want == "" {
				// Only a build with the test keys signs; every other build must get as far as the signature.
				if keysets.TestKeys && err != nil {
					t.Fatal(err)
				}
				if !keysets.TestKeys && (err == nil || !strings.Contains(err.Error(), "signing requires")) {
					t.Fatalf("got error %v, want the refusal to sign", err)
				}
				return
			}
			if err == nil {
				t.Fatal("the replaced feed was not checked")
			}
			if diff := cmp.Diff(tc.want, err.Error()); diff != "" {
				t.Fatal(diff)
			}
			got, err := os.ReadFile(target)
			if tc.previous == absent {
				if !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("a refused run wrote a payload (%v)", err)
				}
			} else if err != nil || string(got) != tc.previous {
				t.Fatalf("a refused run changed the payload (%v)", err)
			}
		})
	}
}
