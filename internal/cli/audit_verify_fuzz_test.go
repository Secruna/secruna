// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"path/filepath"
	"testing"
)

// FuzzAuditVerifyManifest (S2, SEC-4): any bytes in place of one signed or trusted input (input%3: the manifest,
// the --anchor file or the --keyset file) never verify and never crash the command: the exit code is 1 (failed)
// or 2 (unreadable), never 0 or 3. The other two inputs are intact, so that the bytes reach their parser.
func FuzzAuditVerifyManifest(f *testing.F) {
	for i, name := range []string{auditManifest, "anchor.json", "test-keyset.json"} {
		f.Add(uint8(i), auditRead(f, filepath.Join(auditFixture, name)))
		f.Add(uint8(i), []byte(`{"payloadType":"application/vnd.secruna.audit-export.v1+json","payload":"e30=","signatures":[]}`))
		f.Add(uint8(i), []byte(`{}`))
	}

	f.Add(uint8(2), []byte(`{"schema":"secruna.keyset/v1","issued_at":"2026-11-01T00:00:00.000Z","keys":[]}`))

	model := loadAuditExport(f, auditGeneratedKey(f, "secruna-audit-run"))
	intact := model.write(f)
	manifest := auditRead(f, filepath.Join(intact, auditManifest))
	keySet := auditMarshal(f, model.key.keySet())

	f.Fuzz(func(t *testing.T, input uint8, data []byte) {
		dir := t.TempDir()
		anchorFile, keySetFile := filepath.Join(dir, "anchor.json"), filepath.Join(dir, "keyset.json")
		inputs := [][]byte{manifest, auditRead(t, filepath.Join(intact, "anchor.json")), keySet}
		inputs[input%3] = data

		for i, path := range []string{filepath.Join(dir, auditManifest), anchorFile, keySetFile} {
			auditWrite(t, path, inputs[i])
		}

		for _, name := range []string{auditJSONL, auditCSV} {
			auditWrite(t, filepath.Join(dir, name), model.files[name])
		}

		runs := [][]string{{"--keyset", keySetFile, "--anchor", anchorFile}}
		if input%3 == 0 {
			runs = append(runs, nil) // only the key set embedded in the manifest
		}

		for _, extra := range runs {
			stdout, _, code := runCLI(t, append([]string{"audit", "verify", dir, "--format", "json"}, extra...)...)
			if code != 1 && code != 2 {
				t.Fatalf("exit %d for input %d not signed or listed by the run's key; output %q", code, input%3, stdout)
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
