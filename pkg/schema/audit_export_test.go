// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAuditExportManifestSchema(t *testing.T) {
	hash := "sha256:" + strings.Repeat("0", 64)
	doc := map[string]any{
		"schema": "secruna.audit-export/v1", "org_id": "org_00000000000000000000000001", "export_id": "exp_00000000000000000000000001", "created_at": "2026-11-30T12:00:00.000Z",
		"range":           map[string]any{"from_seq": 1, "to_seq": 10000, "from_ts": "2026-11-30T11:00:00.000Z", "to_ts": "2026-11-30T11:59:59.000Z"},
		"first_prev_hash": hash, "last_hash": hash, "record_count": 10000, "erased_payloads": 0,
		"files":      []any{map[string]any{"name": "audit-1-10000.jsonl", "sha256": hash, "size_bytes": 10000}},
		"checkpoint": map[string]any{"payloadType": "application/vnd.secruna.checkpoint.v1+json", "payload": "", "signatures": []any{}}, "keyset": map[string]any{"schema": "secruna.keyset/v1"},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate("audit-export-v1", raw); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"checkpoint", "keyset", "files", "range"} {
		saved := doc[field]
		delete(doc, field)
		raw, _ := json.Marshal(doc)
		if Validate("audit-export-v1", raw) == nil {
			t.Fatalf("missing %s accepted", field)
		}
		doc[field] = saved
	}
	t.Log("published audit-export-v1 schema accepts the manifest shape and rejects absent checkpoint/keyset/files/range")
}
