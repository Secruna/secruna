// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// This allowance checks provenance only. TestClaudeGolden still compares the
// compiler output with the literal testdata bytes, with no placeholder expansion.
// Project decision: only these four file corrections are allowed.
func correctedClaudeSource(name string, source []byte) []byte {
	switch name {
	case "user/settings.after-enforce.json", "user/settings.after-observe.json", "project/settings.local.json":
		return bytes.ReplaceAll(source, []byte("\"--home\",\n              \"~\""), []byte("\"--home\",\n              \"/Volumes/Work/Dev\""))
	case "system/managed-settings.d/50-secruna.json":
		if !bytes.Contains(source, []byte(`"allowManagedMcpServersOnly"`)) {
			return bytes.Replace(source, []byte("  \"allowManagedHooksOnly\": true,\n"), []byte("  \"allowManagedHooksOnly\": true,\n  \"allowManagedMcpServersOnly\": true,\n"), 1)
		}
	}
	return source
}

func checkClaudeGoldenSource(t *testing.T, name string, fixture []byte) {
	t.Helper()
	source, err := os.ReadFile(filepath.Join("../../../docs/examples/compile/claude-code", name))
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(correctedClaudeSource(name, source)), string(fixture)); diff != "" {
		t.Fatalf("documentation example differs beyond authorized corrections (-source +fixture):\n%s", diff)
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

func TestClaudeGoldenProvenanceAllowances(t *testing.T) {
	home := []byte("\"--home\",\n              \"~\"")
	abs := []byte("\"--home\",\n              \"/Volumes/Work/Dev\"")
	managed := []byte("  \"allowManagedHooksOnly\": true,\n")
	locked := []byte("  \"allowManagedHooksOnly\": true,\n  \"allowManagedMcpServersOnly\": true,\n")
	for _, tc := range []struct {
		name           string
		source, copied []byte
		valid          bool
	}{
		{"user/settings.before.json", home, home, true},
		{"user/settings.before.json", home, abs, false},
		{"user/settings.after-enforce.json", home, abs, true},
		{"user/settings.after-observe.json", home, abs, true},
		{"project/settings.local.json", home, abs, true},
		{"project/settings.local.json", abs, abs, true},
		{"system/managed-settings.d/50-secruna.json", managed, locked, true},
		{"system/managed-settings.d/50-secruna.json", locked, locked, true},
		{"project/settings.local.json", []byte(`"Read(~/.ssh/**)"`), []byte(`"Read(/Volumes/Work/Dev/.ssh/**)"`), false},
		{"project/settings.local.json", managed, locked, false},
		{"user/settings.after-enforce.json", home, append(bytes.Clone(abs), '\n'), false},
	} {
		if bytes.Equal(correctedClaudeSource(tc.name, tc.source), tc.copied) != tc.valid {
			t.Errorf("incorrect provenance allowance for %s", tc.name)
		}
	}
}
