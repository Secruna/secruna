// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"runtime"
	"testing"
)

const hashVector = "../../docs/examples/bundle/policy-hash-example.json"

// vectorLayers are the layers of the conformance vector, for the tests that change one input.
func vectorLayers() []HashLayer {
	return []HashLayer{
		{Layer: LayerOrg, Qualifier: "org", SHA256: "sha256:d9317b997c3a57def3b27516f1d1b57cba0758197430cd2fa41b7a03005f76ab", Mode: ModeEnforce},
		{Layer: LayerTeam, Qualifier: "team:payments", SHA256: "sha256:abec13979a943fb5ead3074f43e965c7a31ef78f2657ea35ba98a96c4c687729", Mode: ModeEnforce},
		{Layer: LayerUser, Qualifier: "user", SHA256: "sha256:40f802a6fc2249e9b295055259c17858b90ee5410fa9da9acf3563a122ffaea2", Mode: ModeObserve},
	}
}

func hashOf(t *testing.T, e Engine, layers []HashLayer) string {
	t.Helper()

	h, err := Hash(e, layers)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}

	return h
}

// TestPolicyHashVector: acceptance criterion 1 (C.6, C.9; NFR-0.10). The hash of the inputs
// of the conformance vector is the value the vector states, on every operating system.
func TestPolicyHashVector(t *testing.T) {
	var vector struct {
		Input struct {
			V      int         `json:"v"`
			Engine Engine      `json:"engine"`
			Layers []HashLayer `json:"layers"`
		} `json:"input"`
		PolicyHash string `json:"policy_hash"`
	}

	if err := strict(readFile(t, hashVector), &vector); err != nil {
		t.Fatalf("the vector does not fit the hash input of C.6: %v", err)
	}

	if vector.Input.V != 1 || len(vector.Input.Layers) != 3 || len(vector.PolicyHash) != len("sha256:")+64 {
		t.Fatalf("the vector is not the one of C.6: v %d, %d layers, hash %q", vector.Input.V, len(vector.Input.Layers), vector.PolicyHash)
	}

	got := hashOf(t, vector.Input.Engine, vector.Input.Layers)
	t.Logf("platform=%s/%s policy_hash=%s", runtime.GOOS, runtime.GOARCH, got)
	equal(t, "policy_hash", got, vector.PolicyHash)
	equal(t, "layers of the vector", vector.Input.Layers, vectorLayers())
}

// TestPolicyHashInput: the hashed bytes are the JCS form of the object of C.6.
func TestPolicyHashInput(t *testing.T) {
	sum := sha256.Sum256([]byte(`{"engine":{"builtin_rules":3,"classify_table":5,"secret_patterns":7},` +
		`"layers":[{"layer":"user","mode":"observe","qualifier":"user","sha256":"` + Digest(nil) + `"}],"v":1}`))

	got := hashOf(t, Engine{BuiltinRules: 3, ClassifyTable: 5, SecretPatterns: 7},
		[]HashLayer{{Layer: LayerUser, Qualifier: "user", SHA256: Digest(nil), Mode: ModeObserve}})
	equal(t, "policy_hash", got, "sha256:"+hex.EncodeToString(sum[:]))
	equal(t, "Digest of no text", Digest(nil), "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
}

// TestPolicyHashChanges: acceptance criterion 4 (A.10 rule 4). The version of the
// classification table is part of the hash, and so is every other input.
func TestPolicyHashChanges(t *testing.T) {
	engine := Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}
	base := hashOf(t, engine, vectorLayers())

	change := func(f func(l []HashLayer)) []HashLayer {
		l := vectorLayers()
		f(l)

		return l
	}

	for name, got := range map[string]string{
		"classification table version": hashOf(t, Engine{BuiltinRules: 1, ClassifyTable: 2, SecretPatterns: 1}, vectorLayers()),
		"built-in rule set version":    hashOf(t, Engine{BuiltinRules: 2, ClassifyTable: 1, SecretPatterns: 1}, vectorLayers()),
		"secret pattern table version": hashOf(t, Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 2}, vectorLayers()),
		"document text":                hashOf(t, engine, change(func(l []HashLayer) { l[0].SHA256 = Digest([]byte("x")) })),
		"document mode":                hashOf(t, engine, change(func(l []HashLayer) { l[2].Mode = ModeEnforce })),
		"qualifier":                    hashOf(t, engine, change(func(l []HashLayer) { l[1].Qualifier = "team:docs" })),
		"layer order":                  hashOf(t, engine, change(func(l []HashLayer) { l[0], l[1] = l[1], l[0] })),
		"one layer less":               hashOf(t, engine, vectorLayers()[:2]),
	} {
		if got == base {
			t.Errorf("a change of the %s leaves policy_hash at %s", name, got)
		}
	}

	equal(t, "the same inputs again", hashOf(t, engine, vectorLayers()), base)
}

// TestPolicyHashRefuses: an input that is not one of C.6 has no hash (fail closed).
func TestPolicyHashRefuses(t *testing.T) {
	ok := HashLayer{Layer: LayerOrg, Qualifier: "org", SHA256: Digest(nil), Mode: ModeEnforce}

	for name, l := range map[string]HashLayer{
		"builtin layer":  {Layer: LayerBuiltin, Qualifier: "builtin", SHA256: ok.SHA256, Mode: ModeEnforce},
		"unknown layer":  {Layer: "admin", Qualifier: "admin", SHA256: ok.SHA256, Mode: ModeEnforce},
		"no qualifier":   {Layer: LayerOrg, SHA256: ok.SHA256, Mode: ModeEnforce},
		"no digest":      {Layer: LayerOrg, Qualifier: "org", Mode: ModeEnforce},
		"short digest":   {Layer: LayerOrg, Qualifier: "org", SHA256: "sha256:abcd", Mode: ModeEnforce},
		"upper case hex": {Layer: LayerOrg, Qualifier: "org", SHA256: "sha256:E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", Mode: ModeEnforce},
		"no mode":        {Layer: LayerOrg, Qualifier: "org", SHA256: ok.SHA256},
		"invalid text":   {Layer: LayerOrg, Qualifier: "org\xff", SHA256: ok.SHA256, Mode: ModeEnforce},
	} {
		if h, err := Hash(Engine{1, 1, 1}, []HashLayer{ok, l}); err == nil || h != "" {
			t.Errorf("%s: Hash = %q, %v; want no hash and an error", name, h, err)
		}
	}

	if h, err := Hash(Engine{BuiltinRules: 1, ClassifyTable: 0, SecretPatterns: 1}, []HashLayer{ok}); err == nil || h != "" {
		t.Errorf("engine number 0: Hash = %q, %v; want no hash and an error", h, err)
	}
}
