// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpid

import (
	"encoding/json"
	"maps"
	"os"
	"slices"
	"testing"
)

// TestVectorOracleProvenance compares expected outputs with the independent architecture
// vectors, without computing any expected output through LaunchID or the repository generator.
// It does not assert that the differing fixture inputs have received owner approval.
func TestVectorOracleProvenance(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../docs/examples/mcpid/vectors.json")
	if err != nil {
		t.Fatalf("read normative vectors: %v", err)
	}
	var normative vectorFile
	if err := json.Unmarshal(raw, &normative); err != nil {
		t.Fatalf("decode normative vectors: %v", err)
	}
	local := loadVectors(t)
	if !maps.Equal(normative.AlgorithmVersions, local.AlgorithmVersions) {
		t.Fatalf("algorithm versions: normative %v, local %v", normative.AlgorithmVersions, local.AlgorithmVersions)
	}
	if len(normative.LaunchID) != 36 {
		t.Fatalf("normative launch vector count = %d, want 36", len(normative.LaunchID))
	}
	if want, got := oracleFields(normative), oracleFields(local); !slices.Equal(want, got) {
		t.Fatalf("expected outputs differ:\nnormative %q\nlocal     %q", want, got)
	}
	t.Log("36 vectors: canonical bytes, launch_id and pinned identical to normative expectations")
}

// oracleFields keeps vector identity and every expected field; it deliberately excludes inputs.
func oracleFields(vf vectorFile) []string {
	fields := make([]string, 0, 4*len(vf.LaunchID))
	for _, v := range vf.LaunchID {
		fields = append(fields, v.ID, v.Canonical, v.LaunchID, pinnedString(v.Pinned))
	}
	return fields
}

// TestVectorOracleDetectsMutation proves the provenance check detects a changed oracle even
// if an implementation and the repository generator could agree with that changed oracle.
func TestVectorOracleDetectsMutation(t *testing.T) {
	t.Parallel()
	baseline := loadVectors(t)
	for _, v := range baseline.LaunchID {
		for _, field := range []string{"canonical", "launch_id", "pinned"} {
			t.Run(v.ID+"/"+field, func(t *testing.T) {
				changed := v
				switch field {
				case "canonical":
					changed.Canonical = flipByte(v.Canonical)
				case "launch_id":
					changed.LaunchID = flipByte(v.LaunchID)
				case "pinned":
					pinned := v.Pinned == nil || !*v.Pinned
					changed.Pinned = &pinned
				}
				original := vectorFile{LaunchID: []launchVector{v}}
				mutated := vectorFile{LaunchID: []launchVector{changed}}
				if slices.Equal(oracleFields(original), oracleFields(mutated)) {
					t.Fatal("changed expected field was not detected")
				}
			})
		}
	}
	for name, vectors := range map[string][]launchVector{
		"missing vector": baseline.LaunchID[1:],
		"extra vector":   append(append([]launchVector{}, baseline.LaunchID...), baseline.LaunchID[0]),
	} {
		t.Run(name, func(t *testing.T) {
			if slices.Equal(oracleFields(baseline), oracleFields(vectorFile{LaunchID: vectors})) {
				t.Fatal("changed vector set was not detected")
			}
		})
	}
}
