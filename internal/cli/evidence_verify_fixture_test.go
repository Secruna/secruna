// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build testkeys

package cli_test

import (
	"bytes"
	"encoding/json"
	"flag"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
)

var updateEvidenceFixture = flag.Bool("update-evidence-fixture", false, "rewrite the signed files of testdata/fixtures/evidence-pack") //nolint:gochecknoglobals // test flag

// TestEvidenceFixtureRebuild builds the signed files of testdata/fixtures/evidence-pack from their sources, the
// manifest of docs/examples/evidence/pack-example and the committed pack.xlsx, and requires the committed bytes.
// With -update-evidence-fixture it writes them instead. Ed25519 signatures are deterministic, so a rebuild without
// a change of the sources gives the same files.
func TestEvidenceFixtureRebuild(t *testing.T) {
	t.Parallel()

	key := auditTestKey()
	xlsx := auditRead(t, filepath.Join(evidenceFixture, evidenceXLSX))

	p := &evidencePack{manifest: auditPayload(t, auditRead(t, filepath.Join("../../docs/examples/evidence/pack-example", auditManifest)))}
	p.manifest["files"] = []any{map[string]any{
		"name": evidenceXLSX, "sha256": auditDigest(xlsx), "size_bytes": len(xlsx),
		"media_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	}}

	// The kept anchor is the checkpoint of the pack.
	anchor, err := json.MarshalIndent(p.chain()["checkpoint"], "", " ")
	if err != nil {
		t.Fatal(err)
	}

	for name, want := range map[string][]byte{
		auditManifest: key.seal(t, evidenceManifestPT, p.manifest),
		"anchor.json": anchor,
	} {
		path := filepath.Join(evidenceFixture, name)
		want = append(bytes.TrimSuffix(want, []byte("\n")), '\n')

		if *updateEvidenceFixture {
			auditWrite(t, path, want)
			continue
		}

		if diff := cmp.Diff(string(want), string(auditRead(t, path))); diff != "" {
			t.Errorf("%s differs from its sources; run with -update-evidence-fixture (-want +got):\n%s", name, diff)
		}
	}
}
