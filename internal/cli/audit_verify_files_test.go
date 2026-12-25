// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/cli"
)

// auditLink moves the file name of dir elsewhere and puts a symbolic link to it in its place.
func auditLink(t *testing.T, dir, name string) {
	t.Helper()

	target := filepath.Join(t.TempDir(), name)
	if err := os.Rename(filepath.Join(dir, name), target); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}

// TestVerifyRefusesLinkedFiles: a file of an export or of an evidence pack that is a symbolic link is not
// followed, even when its target has the expected content: exit 2 with nothing on stdout. A link to the export
// directory itself, which the user names, is followed.
func TestVerifyRefusesLinkedFiles(t *testing.T) {
	t.Parallel()

	env := generatedAuditEnv(t)
	key := auditGeneratedKey(t, "secruna-audit-run")
	packKeySet := evidenceRunKeySet(t, key)

	refused := func(t *testing.T, args ...string) {
		t.Helper()

		stdout, stderr, code := runCLI(t, args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, "regular file") {
			t.Errorf("exit %d (want 2), stdout %q, stderr %q", code, stdout, stderr)
		}
	}

	for _, name := range []string{auditManifest, auditJSONL, auditCSV} {
		t.Run("audit/"+name, func(t *testing.T) {
			t.Parallel()

			dir := auditCopy(t, env.dir)
			auditLink(t, dir, name)
			refused(t, "audit", "verify", dir, "--keyset", env.keySet)
		})
	}

	t.Run("audit/linked file as the argument", func(t *testing.T) {
		t.Parallel()

		dir := auditCopy(t, env.dir)
		auditLink(t, dir, auditJSONL)
		refused(t, "audit", "verify", filepath.Join(dir, auditJSONL), "--keyset", env.keySet)
	})

	for i, name := range []string{auditManifest, "a listed file"} {
		t.Run("evidence/"+name, func(t *testing.T) {
			t.Parallel()

			pack := loadEvidencePack(t, key)
			dir := pack.write(t)

			if i > 0 {
				name, _ = pack.file()["name"].(string)
			}

			auditLink(t, dir, name)
			refused(t, "evidence", "verify", dir, "--keyset", packKeySet)
		})
	}

	t.Run("audit/linked directory", func(t *testing.T) {
		t.Parallel()

		link := filepath.Join(t.TempDir(), "export")
		if err := os.Symlink(env.dir, link); err != nil {
			t.Fatal(err)
		}

		if stdout, stderr, code := runCLI(t, "audit", "verify", link, "--keyset", env.keySet); code != 0 {
			t.Errorf("exit %d (want 0), stdout %q, stderr %q", code, stdout, stderr)
		}
	})
}

// TestAuditVerifyFileChangedBeforeWalk: a JSON Lines file that changes after the file check and before the record
// walk is reported as file_hash_mismatch, whatever the walk itself finds: the records that were walked are the
// ones the manifest lists.
func TestAuditVerifyFileChangedBeforeWalk(t *testing.T) {
	t.Parallel()

	env := generatedAuditEnv(t)
	payload := auditMarshal(t, auditPayload(t, auditRead(t, filepath.Join(env.dir, auditManifest))))
	intact := string(auditRead(t, filepath.Join(env.dir, auditJSONL)))
	lines := env.model.lines()

	for _, tc := range []struct{ name, content, reason string }{
		{"unchanged", intact, ""},
		{"same records, other white space", strings.Replace(intact, "{", "{ ", 1), "file_hash_mismatch"},
		{"a blank line in the middle", strings.Join(lines[:2], "\n") + "\n\n" + strings.Join(lines[2:], "\n") + "\n", "file_hash_mismatch"},
		{"a record removed", strings.Join(append(lines[:2:2], lines[3:]...), "\n") + "\n", "file_hash_mismatch"},
		{"a last record without its line end", strings.TrimSuffix(intact, "\n"), "file_hash_mismatch"},
		{"a longer file", intact + strings.Repeat(" ", 1<<20), "file_hash_mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := auditCopy(t, env.dir)
			auditWrite(t, filepath.Join(dir, auditJSONL), []byte(tc.content))

			reason, file, err := cli.WalkAudit(dir, payload)
			if err != nil || reason != tc.reason || (reason != "" && file != auditJSONL) {
				t.Errorf("reason %q of file %q, error %v; want %q", reason, file, err, tc.reason)
			}
		})
	}
}

// TestAuditVerifyManifestSchema: a signed manifest that departs from the published schema audit-export-v1 fails
// as manifest_schema, also when the departure is in a member that the later steps do not read.
func TestAuditVerifyManifestSchema(t *testing.T) {
	t.Parallel()

	env := generatedAuditEnv(t)

	for name, change := range map[string]func(map[string]any){
		"export_id absent": func(m map[string]any) { delete(m, "export_id") },
		"to_ts not a time": func(m map[string]any) {
			r, _ := m["range"].(map[string]any)
			r["to_ts"] = "yesterday"
		},
		"unknown member":            func(m map[string]any) { m["note"] = "x" },
		"erased_payloads negative":  func(m map[string]any) { m["erased_payloads"] = -1 },
		"organisation not an id":    func(m map[string]any) { m["org_id"] = "acme" },
		"record_count not a number": func(m map[string]any) { m["record_count"] = "6" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			e := env.model.clone(t)
			change(e.manifest)

			stdout, stderr, code := runCLI(t, "audit", "verify", e.write(t), "--keyset", env.keySet, "--format", "json")

			var got auditWant
			if err := json.Unmarshal([]byte(stdout), &got); err != nil {
				t.Fatalf("output is not JSON (%v); exit %d, stderr %q", err, code, stderr)
			}

			if want := (auditWant{Status: "failed", Reason: "manifest_schema"}); code != 1 || got != want {
				t.Errorf("exit %d (want 1), outcome %+v, want %+v", code, got, want)
			}
		})
	}
}
