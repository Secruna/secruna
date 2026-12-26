// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestEvidenceVerifyOutputFormats (NFR-0.13): the Markdown and JSON outputs carry the status and the facts of the
// text output, for a verified, a self-consistent, a not comparable and a failed pack, with the same exit codes.
func TestEvidenceVerifyOutputFormats(t *testing.T) {
	t.Parallel()

	key := auditGeneratedKey(t, "secruna-audit-run")
	p, keySet := loadEvidencePack(t, key), evidenceRunKeySet(t, key)
	dir, digest := p.write(t), auditDigest(auditCanon(t, key.keySet()))

	p.anchor["seq"] = 7
	other := p.write(t)

	broken := p.write(t)
	evidenceChangeCell(t, filepath.Join(broken, evidenceXLSX))

	facts := func(status, anchor, source string) map[string]any {
		return map[string]any{
			"status": status, "files": []any{evidenceXLSX}, "state": "draft", "head_seq": 1.0, "head_hash": evidenceHead,
			"anchor": anchor, "key_id": key.kid, "keyset": source, "keyset_sha256": digest,
		}
	}

	for _, tc := range []struct {
		name string
		args []string
		code int
		json map[string]any
		md   []string
	}{
		{
			"verified",
			[]string{dir, "--keyset", keySet, "--anchor", filepath.Join(dir, "anchor.json")},
			0, facts("ok", "anchor matches", "supplied"),
			[]string{"# secruna evidence verify\n\n**pack verified**\n\n| Item | Value |\n|---|---|\n| status | ok |\n", "| anchor | anchor matches |\n", "| key set | " + digest + " |\n"},
		},
		{
			"embedded only",
			[]string{dir, "--anchor", filepath.Join(dir, "anchor.json")},
			1, facts("self_consistent", "anchor matches", "embedded"),
			[]string{"**self-consistent; signer not verified**\n", "| status | self_consistent |\n"},
		},
		{
			"other position",
			[]string{other, "--keyset", keySet, "--anchor", filepath.Join(other, "anchor.json")},
			3, facts("unverifiable", "anchor is for another position (anchor seq 7, pack seq 1)", "supplied"),
			[]string{"**anchor not compared**\n", "| status | unverifiable |\n"},
		},
		{
			"changed file",
			[]string{broken, "--keyset", keySet},
			1,
			map[string]any{"status": "failed", "step": "files", "reason": "file_hash_mismatch", "file": evidenceXLSX},
			[]string{"**verification failed**\n", "| reason | file_hash_mismatch |\n", "| file | pack.xlsx |\n"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			stdout, _, code := runCLI(t, append([]string{"evidence", "verify", "--format", "json"}, tc.args...)...)

			var got map[string]any
			if err := json.Unmarshal([]byte(stdout), &got); err != nil || code != tc.code {
				t.Errorf("json: exit %d (want %d), %v:\n%s", code, tc.code, err, stdout)
			}

			if diff := cmp.Diff(tc.json, got); diff != "" {
				t.Errorf("json (-want +got):\n%s", diff)
			}

			stdout, _, code = runCLI(t, append([]string{"evidence", "verify", "--format", "md"}, tc.args...)...)
			if code != tc.code {
				t.Errorf("md: exit %d, want %d", code, tc.code)
			}

			for _, s := range tc.md {
				if !strings.Contains(stdout, s) {
					t.Errorf("md lacks %q:\n%s", s, stdout)
				}
			}
		})
	}
}

// TestEvidenceVerifyUnlistedFiles: an entry of the pack directory that the signed manifest does not list is named
// in every format, so that nobody takes it for a verified file. The exit code stays that of the pack, the files
// named on the command line are not reported, and a name cannot put markup or a control character into the output.
func TestEvidenceVerifyUnlistedFiles(t *testing.T) {
	t.Parallel()

	key := auditGeneratedKey(t, "secruna-audit-run")
	dir := loadEvidencePack(t, key).write(t)
	keySet, anchor := filepath.Join(dir, "keyset.json"), filepath.Join(dir, "anchor.json")
	auditWrite(t, keySet, auditMarshal(t, key.keySet()))

	verify := func(args ...string) string {
		t.Helper()

		stdout, stderr, code := runCLI(t, append([]string{"evidence", "verify", dir, "--keyset", keySet}, args...)...)
		if code != 0 {
			t.Fatalf("%v: exit %d (want 0), stderr %q, output:\n%s", args, code, stderr, stdout)
		}

		return stdout
	}

	if stdout := verify("--anchor", anchor); strings.Contains(stdout, "unlisted") {
		t.Errorf("a file named on the command line is reported:\n%s", stdout)
	}

	auditWrite(t, filepath.Join(dir, "extra [x](y).pdf"), []byte("not covered"))

	if err := os.Mkdir(filepath.Join(dir, "more"), 0o700); err != nil {
		t.Fatal(err)
	}

	const names = "anchor.json, extra??x??y?.pdf, more/"

	if stdout := verify(); !strings.Contains(stdout, "unlisted   3 not covered by the manifest ("+names+")\n") {
		t.Errorf("text output:\n%s", stdout)
	}

	if stdout := verify("--format", "md"); !strings.Contains(stdout, "| unlisted | 3 not covered by the manifest ("+names+") |\n") {
		t.Errorf("md output:\n%s", stdout)
	}

	if stdout := verify("--format", "json"); !strings.Contains(stdout, `"unlisted":["anchor.json","extra??x??y?.pdf","more/"],"unlisted_count":3`) {
		t.Errorf("json output:\n%s", stdout)
	}

	for i := range 100 {
		auditWrite(t, filepath.Join(dir, "zz"+strings.Repeat("z", i)), nil)
	}

	if stdout := verify(); !strings.Contains(stdout, "unlisted   103 not covered by the manifest (") || !strings.Contains(stdout, ", and 39 more)\n") {
		t.Errorf("text output with many entries:\n%s", stdout)
	}
}

// TestEvidenceVerifyDeclaredSize: a signed manifest whose files add up to more than 1 GiB is refused before a file
// is read, so a declared size cannot keep the command hashing; one file and the sum are both limited.
func TestEvidenceVerifyDeclaredSize(t *testing.T) {
	t.Parallel()

	const limit = 1 << 30

	key := auditGeneratedKey(t, "secruna-audit-run")
	keySet := evidenceRunKeySet(t, key)

	for _, tc := range []struct {
		name  string
		sizes []int64
		want  string
	}{
		{"at the limit", []int64{limit}, "reason     file_hash_mismatch\n"}, // read, and shorter than declared
		{"one file over", []int64{limit + 1}, "reason     manifest_schema\ndetail     declared_size_over_limit\n"},
		{"sum over", []int64{limit, 1}, "reason     manifest_schema\ndetail     declared_size_over_limit\n"},
		{"largest integers", []int64{1<<53 - 1, 1<<53 - 1}, "reason     manifest_schema\ndetail     declared_size_over_limit\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := loadEvidencePack(t, key)
			dir := p.write(t)

			var files []any
			for i, size := range tc.sizes {
				files = append(files, map[string]any{"name": strings.Repeat("a", i) + evidenceXLSX, "sha256": auditDigest(p.xlsx), "size_bytes": size})
			}

			p.manifest["files"] = files
			auditWrite(t, filepath.Join(dir, auditManifest), key.seal(t, evidenceManifestPT, p.manifest))

			stdout, _, code := runCLI(t, "evidence", "verify", dir, "--keyset", keySet)
			if code != 1 || !strings.Contains(stdout, tc.want) {
				t.Errorf("exit %d (want 1), output lacks %q:\n%s", code, tc.want, stdout)
			}
		})
	}
}

// TestEvidenceVerifyHostileInputs (SEC-4): oversized, deeply nested, cut and bit-changed manifests, anchors and key
// sets end in exit 1 or 2, never in a verified or a not comparable pack and never in a crash.
func TestEvidenceVerifyHostileInputs(t *testing.T) {
	t.Parallel()

	key := auditGeneratedKey(t, "secruna-audit-run")
	source := loadEvidencePack(t, key).write(t)
	xlsx, manifest := auditRead(t, filepath.Join(source, evidenceXLSX)), auditRead(t, filepath.Join(source, auditManifest))
	anchor, keySet := auditRead(t, filepath.Join(source, "anchor.json")), auditMarshal(t, key.keySet())

	run := func(t *testing.T, name string, manifest, anchor, keySet []byte) {
		t.Helper()

		dir := t.TempDir()
		for file, body := range map[string][]byte{evidenceXLSX: xlsx, auditManifest: manifest, "anchor.json": anchor, "keyset.json": keySet} {
			auditWrite(t, filepath.Join(dir, file), body)
		}

		stdout, _, code := runCLI(t, "evidence", "verify", dir, "--keyset", filepath.Join(dir, "keyset.json"), "--anchor", filepath.Join(dir, "anchor.json"))
		if code != 1 && code != 2 || strings.Contains(stdout, "pack verified") {
			t.Errorf("%s: exit %d (want 1 or 2), output:\n%s", name, code, stdout)
		}
	}

	nested := bytes.Repeat([]byte("["), 1<<20)

	for name, body := range map[string][]byte{
		"empty": nil, "null": []byte("null"), "oversized": bytes.Repeat([]byte(" "), 17<<20), "nested": nested,
		"nested payload": key.seal(t, evidenceManifestPT, json.RawMessage(`{"schema":"secruna.evidence-manifest/v1","files":`+strings.Repeat("[", 500)+strings.Repeat("]", 500)+"}")),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			run(t, "manifest", body, anchor, keySet)
			run(t, "anchor", manifest, body, keySet)
			run(t, "key set", manifest, anchor, body)
		})
	}

	// Each document cut, and with one bit changed, at positions spread over its whole length.
	for name, doc := range map[string][]byte{"manifest": manifest, "anchor": anchor} {
		t.Run(name+" changed", func(t *testing.T) {
			t.Parallel()

			for i := range 60 {
				at := i * (len(doc) - 2) / 60
				flipped := bytes.Clone(doc)
				flipped[at] ^= 1

				for change, body := range map[string][]byte{"cut": doc[:at], "bit": flipped} {
					if name == "manifest" {
						run(t, change, body, anchor, keySet)
					} else {
						run(t, change, manifest, body, keySet)
					}
				}
			}
		})
	}
}

// TestEvidenceVerifyHostileSignedMembers (SEC-4, SEC-109): a valid signature does not make a document usable. Each
// member that the verification reads from the manifest, the embedded checkpoint and the anchor, absent or with a
// value of another kind in a correctly signed document, ends in exit 1: never a verified pack, never a crash.
func TestEvidenceVerifyHostileSignedMembers(t *testing.T) {
	t.Parallel()

	key := auditGeneratedKey(t, "secruna-audit-run")
	keySet := evidenceRunKeySet(t, key)

	values := map[string]json.RawMessage{
		"absent": nil, "null": json.RawMessage(`null`), "boolean": json.RawMessage(`true`), "fraction": json.RawMessage(`1.5`),
		"negative": json.RawMessage(`-1`), "empty text": json.RawMessage(`""`), "empty list": json.RawMessage(`[]`),
		"empty object": json.RawMessage(`{}`), "nested": json.RawMessage(strings.Repeat("[", 60) + strings.Repeat("]", 60)),
	}

	for _, doc := range []struct {
		name    string
		members []string
		in      func(p *evidencePack) map[string]any
	}{
		{"manifest", []string{"org_id", "state", "chain", "files"}, func(p *evidencePack) map[string]any { return p.manifest }},
		{"chain", []string{"head_seq", "head_hash", "checkpoint"}, (*evidencePack).chain},
		{"file", []string{"name", "sha256", "size_bytes"}, (*evidencePack).file},
		{"checkpoint", []string{"org_id", "seq", "head_hash"}, func(p *evidencePack) map[string]any { return p.checkpoint }},
		{"anchor", []string{"org_id", "seq", "head_hash"}, func(p *evidencePack) map[string]any { return p.anchor }},
	} {
		for _, member := range doc.members {
			t.Run(doc.name+" "+member, func(t *testing.T) {
				t.Parallel()

				for name, value := range values {
					p := loadEvidencePack(t, key)
					dir := p.write(t)

					// write fills in the hashes, the key set and the checkpoint; the member changes after it.
					object := doc.in(p)
					if object[member] = value; value == nil {
						delete(object, member)
					}

					if doc.name == "checkpoint" {
						p.chain()["checkpoint"] = auditUnmarshal(t, key.seal(t, auditCheckPT, p.checkpoint))
					}

					auditWrite(t, filepath.Join(dir, auditManifest), key.seal(t, evidenceManifestPT, p.manifest))
					auditWrite(t, filepath.Join(dir, "anchor.json"), key.seal(t, auditCheckPT, p.anchor))

					stdout, _, code := runCLI(t, "evidence", "verify", dir, "--keyset", keySet, "--anchor", filepath.Join(dir, "anchor.json"))
					if code != 1 || !strings.HasPrefix(stdout, "verification failed\nstatus     failed\n") {
						t.Errorf("%s: exit %d (want 1), output:\n%s", name, code, stdout)
					}
				}
			})
		}
	}
}
