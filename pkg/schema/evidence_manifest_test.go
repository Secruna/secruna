// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestEvidenceManifestSchema: the published evidence-manifest-v1 schema accepts the manifest of the example pack
// and refuses it without a required member, with an unknown member, with an unknown state, without a file, and in
// the state reviewed without a reviewer.
func TestEvidenceManifestSchema(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "examples", "evidence", "pack-example", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}

	if err := Validate("evidence-manifest-v1", raw); err != nil {
		t.Fatalf("the example manifest: %v", err)
	}

	mutations := map[string]func(doc map[string]any){
		"unknown member":            func(doc map[string]any) { doc["extra"] = true },
		"unknown state":             func(doc map[string]any) { doc["state"] = "evidenced" },
		"reviewed without reviewer": func(doc map[string]any) { doc["state"] = "reviewed" },
		"no file":                   func(doc map[string]any) { doc["files"] = []any{} },
	}
	for _, member := range []string{"files", "chain", "keyset", "framework", "mapping", "period", "population", "coverage", "generated_at"} {
		mutations["without "+member] = func(doc map[string]any) { delete(doc, member) }
	}

	for name, mutate := range mutations {
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}

		mutate(doc)

		changed, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}

		if Validate("evidence-manifest-v1", changed) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
