// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"path/filepath"
	"testing"
)

// FuzzAuditVerifyManifest (S2, SEC-4): any bytes in place of manifest.dsse.json never verify under an independent
// key set and never crash the command: the exit code is 1 (failed) or 2 (unreadable), never 0 or 3.
func FuzzAuditVerifyManifest(f *testing.F) {
	f.Add(auditRead(f, filepath.Join(auditFixture, auditManifest)))
	f.Add([]byte(`{"payloadType":"application/vnd.secruna.audit-export.v1+json","payload":"e30=","signatures":[]}`))
	f.Add([]byte(`{}`))

	key := auditGeneratedKey(f, "secruna-audit-run")
	keySet := filepath.Join(f.TempDir(), "keyset.json")
	auditWrite(f, keySet, auditMarshal(f, key.keySet()))
	jsonl := auditRead(f, filepath.Join(auditFixture, auditJSONL))

	f.Fuzz(func(t *testing.T, manifest []byte) {
		dir := t.TempDir()
		auditWrite(t, filepath.Join(dir, auditManifest), manifest)
		auditWrite(t, filepath.Join(dir, auditJSONL), jsonl)

		for _, extra := range [][]string{{"--keyset", keySet}, nil} {
			stdout, _, code := runCLI(t, append([]string{"audit", "verify", dir, "--format", "json"}, extra...)...)
			if code != 1 && code != 2 {
				t.Fatalf("exit %d for a manifest not signed by the key set; output %q", code, stdout)
			}
		}
	})
}

// FuzzAuditVerifyRecords (S2, SEC-4): any bytes as the JSON Lines file, under a manifest re-signed over them, end
// in a result (exit 0 or 1) and never crash (exit 3).
func FuzzAuditVerifyRecords(f *testing.F) {
	f.Add(auditRead(f, filepath.Join(auditFixture, auditJSONL)))
	f.Add([]byte("{\"seq\":1}\n\n[1]\n"))
	f.Add([]byte(""))

	model := loadAuditExport(f, auditGeneratedKey(f, "secruna-audit-run"))
	keySet := filepath.Join(f.TempDir(), "keyset.json")
	auditWrite(f, keySet, auditMarshal(f, model.key.keySet()))

	f.Fuzz(func(t *testing.T, jsonl []byte) {
		e := model.clone(t)
		e.files[auditJSONL] = jsonl

		stdout, _, code := runCLI(t, "audit", "verify", e.write(t), "--keyset", keySet, "--format", "json")
		if code != 0 && code != 1 {
			t.Fatalf("exit %d; output %q", code, stdout)
		}
	})
}
