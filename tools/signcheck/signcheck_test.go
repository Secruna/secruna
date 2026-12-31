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
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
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

// pythonKeyID returns the key id that only the Python side signs with: the bundle script's KID for Ed25519 and
// the adapter's P-256 key otherwise. An unknown algorithm gets an id that no vector carries.
func pythonKeyID(algorithm string) string {
	switch algorithm {
	case "ed25519":
		return "org_01jcz8p4m2n6q8r0s2t4v6w8x0-bundle-1"
	case "ecdsa-p256-sha256":
		return "test-python-p256"
	default:
		return "\x00unknown-algorithm"
	}
}

// treeDigest hashes the names, modification times and contents of every file under dirs, in lexical order, so
// that rewriting a file with the same bytes also changes it.
func treeDigest(t *testing.T, dirs ...string) [32]byte {
	t.Helper()
	h := sha256.New()
	for _, dir := range dirs {
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		fsys := root.FS()
		err = fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			data, err := fs.ReadFile(fsys, path)
			h.Write(fmt.Appendf(nil, "%s\x00%s\x00%d\x00%d\x00", dir, path, info.ModTime().UnixNano(), len(data)))
			h.Write(data)
			return err
		})
		if cerr := root.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return [32]byte(h.Sum(nil))
}

// TestReferenceIsOffline loads the adapter without vectors and then tries what its audit hook refuses. The addresses
// are numeric and local, so that no attempt leaves the machine even without the hook.
func TestReferenceIsOffline(t *testing.T) {
	python, err := referencePython(pythonCandidates(os.Getenv("BIN")), exec.LookPath)
	if err != nil {
		t.Fatal(err)
	}
	const load = "import os, runpy, socket, subprocess, sys; runpy.run_path('reference.py'); "
	run := func(probe string) (string, error) {
		cmd := exec.CommandContext(t.Context(), python, "-I", "-B", "-c", load+probe)
		cmd.Stdin = strings.NewReader("[]")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run("pass"); err != nil || !strings.HasSuffix(out, "[]") {
		t.Fatalf("adapter without vectors: %v\n%s", err, out)
	}
	for _, probe := range []string{
		"socket.socket()",
		"socket.getaddrinfo('127.0.0.1', 9)",
		"subprocess.run([sys.executable, '-I', '-c', ''])",
		"os.system('exit 0')",
	} {
		if out, err := run(probe); err == nil || !strings.Contains(out, "refused in the reference adapter") {
			t.Errorf("%s was not refused: %v\n%s", probe, err, out)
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
	// The generator writes schemas and examples; the adapter must not run it.
	written := []string{"../../docs/examples/bundle", "../../docs/examples/mcpid", "../../docs/schemas", "."}
	before := treeDigest(t, written...)
	cmd := exec.CommandContext(ctx, python, "-I", "-B", "reference.py")
	cmd.Stdin = bytes.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("Python reference: %v\n%s", err, stderr.Bytes())
	}
	if treeDigest(t, written...) != before {
		t.Fatal("Python reference changed files")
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
		// Python must sign with its own key: an adapter that echoes the Go vectors fails here.
		var wireKS struct {
			Keys []struct {
				Kid       string `json:"kid"`
				PublicKey string `json:"public_key"`
			} `json:"keys"`
		}
		var wireEnv struct {
			Signatures []struct {
				KeyID string `json:"keyid"`
			} `json:"signatures"`
		}
		if json.Unmarshal(v.KeySet, &wireKS) != nil || json.Unmarshal(v.Envelope, &wireEnv) != nil ||
			len(wireKS.Keys) != 1 || len(wireEnv.Signatures) != 1 {
			t.Fatal("malformed Python vector")
		}
		want := pythonKeyID(v.Algorithm)
		if wireKS.Keys[0].Kid != want || wireEnv.Signatures[0].KeyID != want || bytes.Contains(vectors[i].KeySet, []byte(wireKS.Keys[0].PublicKey)) {
			t.Fatalf("Python %s vector is not signed with the Python key %q", v.Algorithm, want)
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
