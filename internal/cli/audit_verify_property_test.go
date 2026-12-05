// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"testing"

	"github.com/secruna/secruna/pkg/chain"
)

// auditPropertyChecks is the number of random exports of the property.
const auditPropertyChecks = 60

// generatedExport returns an export of n records signed by key: the chain, a manifest over the whole range with
// the JSON Lines file only, and an export checkpoint at the head.
func generatedExport(t *testing.T, key auditKey, n int) *auditExport {
	t.Helper()

	const org = "org_01jcz8p4m2n6q8r0s2t4v6w8x0"

	app, err := chain.NewAppender(chain.AuditLog(), chain.GenesisLink())
	if err != nil {
		t.Fatal(err)
	}

	var lines []string

	for i := range n {
		line, err := app.Append(map[string]any{
			"schema": "secruna.audit/v1", "org_id": org, "ts": fmt.Sprintf("2026-11-22T10:00:%02d.000Z", i),
			"id": fmt.Sprintf("aud_01jd3s%020d", i), "type": "policy.published", "source": "server",
			"actor": map[string]any{"type": "system"}, "payload": map[string]any{"n": i},
		})
		if err != nil {
			t.Fatal(err)
		}

		lines = append(lines, string(line))
	}

	cp := map[string]any{
		"schema": "secruna.checkpoint/v1", "org_id": org, "seq": n, "head_hash": app.Head().Hash, "first_seq": 1,
		"record_count": n, "created_at": "2026-11-22T11:00:00.000Z", "previous_checkpoint_hash": chain.GenesisHash,
		"reason": "export",
	}
	e := &auditExport{key: key, checkpoint: cp, anchor: cp, files: map[string][]byte{}}
	e.manifest = map[string]any{
		"schema": "secruna.audit-export/v1", "org_id": org, "export_id": "exp_01jd4b00000000000000000001",
		"created_at": "2026-11-22T11:00:00.200Z",
		"range": map[string]any{
			"from_seq": 1, "to_seq": n, "from_ts": "2026-11-22T10:00:00.000Z", "to_ts": "2026-11-22T10:59:00.000Z",
		},
		"first_prev_hash": chain.GenesisHash, "last_hash": app.Head().Hash, "record_count": n, "erased_payloads": 0,
		"files": []any{map[string]any{"name": auditJSONL, "records": n}}, "tombstones": []any{},
	}
	e.setLines(lines)

	return e
}

// TestAuditVerifyPropertySingleMutation (NFR-4.6, SEC-96): one random modification, payload change, removal,
// reordering, renumbering or duplication of a record in a generated export, whose manifest is re-hashed and
// re-signed over the changed file, always fails and names the line of the first changed record. Removing the
// last record is reported as truncated_or_extended with the line and seq of the missing record and the record
// counts of the file and the manifest. The export key is generated
// by the run; the generator of mutations is seeded with a constant.
func TestAuditVerifyPropertySingleMutation(t *testing.T) {
	t.Parallel()

	key := auditGeneratedKey(t, "secruna-audit-run")
	keySet := filepath.Join(t.TempDir(), "keyset.json")
	auditWrite(t, keySet, auditMarshal(t, key.keySet()))

	r := rand.New(rand.NewPCG(321, 96)) //nolint:gosec // G404: deterministic test generator, not a secret

	for i := range auditPropertyChecks {
		n := 2 + r.IntN(10)
		e := generatedExport(t, key, n)
		lines := e.lines()
		p := r.IntN(n)
		kind := r.IntN(6)

		wantLine, tail := p+1, false

		switch kind {
		case 0: // a hashed member changes
			lines[p] = auditSet(t, lines[p], "type", "policy.rewritten")
		case 1: // the detached payload changes
			lines[p] = auditSet(t, lines[p], "payload", map[string]any{"n": -1})
		case 2: // removal
			tail = p == n-1
			lines = slices.Delete(lines, p, p+1)
		case 3: // reorder with the next record, or with the previous one at the end
			if p == n-1 {
				p, wantLine = p-1, p
			}

			lines[p], lines[p+1] = lines[p+1], lines[p]
		case 4: // removal and renumbering of the rest
			tail = p == n-1
			lines = slices.Delete(lines, p, p+1)

			for j := p; j < len(lines); j++ {
				lines[j] = auditSet(t, lines[j], "seq", j+1)
			}
		case 5: // duplication
			lines = slices.Insert(lines, p+1, lines[p])
			wantLine = p + 2
		}

		e.setLines(lines)
		stdout, stderr, code := runCLI(t, "audit", "verify", e.write(t), "--keyset", keySet, "--format", "json")

		var got struct {
			auditWant
			Records  int `json:"records"`
			Expected int `json:"expected"`
		}
		if err := json.Unmarshal([]byte(stdout), &got); err != nil {
			t.Fatalf("check %d: output is not JSON (%v); exit %d, stderr %q", i, err, code, stderr)
		}

		tailWant := auditWant{
			Status: "failed", Reason: "truncated_or_extended", File: auditJSONL, Line: n, ExpectedSeq: int64(n),
		}

		switch {
		case code != 1 || got.Status != "failed":
			t.Errorf("check %d (n %d, kind %d, pos %d): exit %d, status %q; want 1, failed", i, n, kind, p, code, got.Status)
		case tail && (got.auditWant != tailWant || got.Records != n-1 || got.Expected != n):
			t.Errorf("check %d (n %d, kind %d): tail removal reported as %+v, %d of %d records", i, n, kind, got.auditWant, got.Records, got.Expected)
		case got.Line != wantLine || got.File != auditJSONL:
			t.Errorf("check %d (n %d, kind %d, pos %d): line %d of %q (%s), want line %d", i, n, kind, p, got.Line, got.File, got.Reason, wantLine)
		}
	}
}

// auditSet returns the record line with one member set.
func auditSet(t *testing.T, line, name string, value any) string {
	t.Helper()

	r := auditUnmarshal(t, []byte(line))
	r[name] = value

	return string(auditMarshal(t, r))
}
