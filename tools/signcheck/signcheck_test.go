// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package signcheck

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/sign"
)

type digestSigner struct{ key *ecdsa.PrivateKey }

func (s digestSigner) KeyID() string     { return "test-p256" }
func (s digestSigner) Algorithm() string { return "ecdsa-p256-sha256" }
func (s digestSigner) Sign(_ context.Context, message []byte) ([]byte, error) {
	digest := sha256.Sum256(message)
	return s.key.Sign(nil, digest[:], crypto.SHA256)
}

type vector struct {
	Algorithm string          `json:"algorithm"`
	Envelope  json.RawMessage `json:"envelope"`
	KeySet    json.RawMessage `json:"keyset"`
}

// pythonCandidates lists the interpreters to try, in order: the environment that
// tools/pins.sh provisions ($BIN/.venv, default <repo>/bin/.venv; the test runs in
// tools/signcheck), then python3 on PATH. Gate targets need not put the venv on PATH.
func pythonCandidates(bin string) []string {
	if bin == "" {
		bin = filepath.Join("..", "..", "bin")
	}
	return []string{filepath.Join(bin, ".venv", "bin", "python3"), "python3"}
}

func referencePython(candidates []string, lookPath func(string) (string, error)) (string, error) {
	for _, candidate := range candidates {
		if python, err := lookPath(candidate); err == nil {
			return python, nil
		}
	}
	return "", fmt.Errorf("reference Python unavailable: tried %v", candidates)
}

func TestPythonCandidates(t *testing.T) {
	got := pythonCandidates("")
	want := []string{filepath.Join("..", "..", "bin", ".venv", "bin", "python3"), "python3"}
	if !slices.Equal(got, want) {
		t.Fatalf("default candidates: got %v, want %v", got, want)
	}
	got = pythonCandidates(filepath.Join("custom", "bin"))
	if got[0] != filepath.Join("custom", "bin", ".venv", "bin", "python3") || got[1] != "python3" {
		t.Fatalf("BIN candidates: got %v", got)
	}
}

func TestReferencePython(t *testing.T) {
	candidates := []string{
		filepath.Join("bin", ".venv", "bin", "python3"),
		"python3",
	}
	for available := range len(candidates) + 1 {
		calls := 0
		got, err := referencePython(candidates, func(candidate string) (string, error) {
			if calls >= len(candidates) || candidate != candidates[calls] {
				t.Fatalf("unexpected interpreter candidate %q at call %d", candidate, calls)
			}
			calls++
			if calls > available {
				return candidate, nil
			}
			return "", exec.ErrNotFound
		})
		if available == len(candidates) {
			if err == nil || got != "" || calls != len(candidates) {
				t.Fatalf("missing interpreters: got %q, %v after %d calls", got, err, calls)
			}
		} else if err != nil || got != candidates[available] || calls != available+1 {
			t.Fatalf("candidate %d: got %q, %v after %d calls", available, got, err, calls)
		}
	}
}

func TestCrossImplementationPython(t *testing.T) {
	seed := sha256.Sum256([]byte("secruna-public-test-crossimpl-fixture"))
	private := ed25519.NewKeyFromSeed(seed[:])
	ed, err := sign.NewEd25519Signer("test-ed25519", private)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), seed[:])
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var vectors []vector
	for _, c := range []struct {
		s      sign.Signer
		public []byte
	}{{ed, private[32:]}, {digestSigner{ec}, der}} {
		// Exceeds KMS's raw-message size, while its digest remains 32 bytes.
		payload := append([]byte(`{"schema":"secruna.bundle/v1","data":"`), bytes.Repeat([]byte("x"), 5000)...)
		payload = append(payload, []byte(`"}`)...)
		env, err := sign.Seal(t.Context(), c.s, "application/vnd.secruna.bundle.v1+json", payload)
		if err != nil {
			t.Fatal(err)
		}
		keyset, err := json.Marshal(map[string]any{"schema": "secruna.keyset/v1", "keys": []any{map[string]any{
			"kid": c.s.KeyID(), "alg": c.s.Algorithm(), "purpose": "bundle", "public_key": base64.StdEncoding.EncodeToString(c.public),
			"not_before": "2026-01-01T00:00:00.000Z", "not_after": "2027-12-31T23:59:59.999Z",
		}}})
		if err != nil {
			t.Fatal(err)
		}
		vectors = append(vectors, vector{c.s.Algorithm(), env, keyset})
	}
	input, err := json.Marshal(vectors)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	python, err := referencePython(pythonCandidates(os.Getenv("BIN")), exec.LookPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, python, "-I", "-B", "reference.py")
	cmd.Stdin = bytes.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("Python reference: %v\n%s", err, stderr.Bytes())
	}
	var returned []vector
	if err := json.Unmarshal(output, &returned); err != nil {
		t.Fatal(err)
	}
	if len(returned) != 2 {
		t.Fatal("missing Python vectors")
	}
	for i, v := range returned {
		if v.Algorithm != vectors[i].Algorithm {
			t.Fatal("wrong algorithm returned")
		}
		ks, err := sign.LoadKeySet(v.KeySet)
		if err != nil {
			t.Fatal(err)
		}
		env, err := sign.ParseEnvelope(v.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		at := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
		payload, _, err := sign.Verify(env, ks, sign.PurposeBundle, at)
		if err != nil || len(payload) == 0 {
			t.Fatalf("Python %s rejected: %v", v.Algorithm, err)
		}
		for _, field := range []string{"payload", "payloadType"} {
			var wire map[string]any
			if err := json.Unmarshal(v.Envelope, &wire); err != nil {
				t.Fatal(err)
			}
			if field == "payload" {
				changed := bytes.Clone(payload)
				changed[len(changed)/2] ^= 1
				wire[field] = base64.StdEncoding.EncodeToString(changed)
			} else {
				wire[field] = "application/vnd.secruna.membership.v1+json"
			}
			raw, err := json.Marshal(wire)
			if err != nil {
				t.Fatal(err)
			}
			env, err := sign.ParseEnvelope(raw)
			if err != nil {
				t.Fatal(err)
			}
			got, kid, err := sign.Verify(env, ks, sign.PurposeBundle, at)
			if sign.Rejection(err) != "signature_invalid" || got != nil || kid != "" {
				t.Fatalf("%s mutation accepted: %v", field, err)
			}
		}
		t.Logf("%s: Go -> Python and Python -> Go verified; payload/type mutations rejected", v.Algorithm)
	}
}
