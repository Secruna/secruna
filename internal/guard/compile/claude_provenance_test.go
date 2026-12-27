// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// checkClaudeGoldenSource fails unless the golden file is the published example, byte for byte.
func checkClaudeGoldenSource(t *testing.T, name string, fixture []byte) {
	t.Helper()
	source, err := os.ReadFile(filepath.Join("../../../docs/examples/compile/claude-code", name))
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(source), string(fixture)); diff != "" {
		t.Fatalf("documentation example differs from the golden file (-example +golden):\n%s", diff)
	}
	t.Logf("example provenance verified: %s", name)
}

func TestClaudeGoldenProvenance(t *testing.T) {
	for _, name := range []string{"user/settings.before.json", "user/settings.after-enforce.json", "user/settings.after-observe.json", "project/settings.local.json", "system/managed-settings.d/50-secruna.json"} {
		t.Run(name, func(t *testing.T) {
			readClaude(t, name) // Reads both originals and copies, failing on absent originals.
		})
	}
}
