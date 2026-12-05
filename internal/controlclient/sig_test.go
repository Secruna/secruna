// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func testKey() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)) }

func TestSignatureVectors(t *testing.T) {
	f, err := os.Open("../../testdata/conformance/rfc9421-ed25519.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	rows := bufio.NewScanner(f)
	count, line := 0, 0
	for rows.Scan() {
		line++
		var v vectorRow
		dec := json.NewDecoder(bytes.NewReader(rows.Bytes()))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("line %d: %v", line, err)
		}
		if v.Provenance != nil {
			if line != 1 || v.Name != "" {
				t.Fatalf("line %d: provenance must be the only member of the first line", line)
			}
			continue
		}
		if v.Name == "" || v.ID == "" || v.PublicKey == "" || v.Signature == "" {
			t.Fatalf("line %d: vector lacks name, id, public_key or signature", line)
		}
		count++
		t.Run(v.Name, func(t *testing.T) {
			if v.PublicKey != base64.StdEncoding.EncodeToString(testKey().Public().(ed25519.PublicKey)) {
				t.Fatal("vector public key is not the shared test key")
			}
			r, err := http.NewRequestWithContext(t.Context(), v.Method, v.Target, strings.NewReader(v.Body))
			if err != nil {
				t.Fatal(err)
			}
			base := applySignature(r, []byte(v.Body), testKey(), strings.TrimPrefix(v.Input, "sig1="))
			if base != v.Base || r.Header.Get("Content-Digest") != v.Digest || r.Header.Get("Signature-Input") != v.Input {
				t.Fatalf("vector mismatch: %q", base)
			}
			if r.Header.Get("Signature") != v.Signature {
				t.Fatal("signature differs from the vector's signature column")
			}
		})
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		t.Fatal("no vectors")
	}
}

// vectorRow names every column of the shared vector file; an unknown column
// fails the test instead of being ignored.
type vectorRow struct {
	Provenance *struct {
		Origin                         string `json:"origin"`
		Date                           string `json:"date"`
		ReviewedForClientNames         bool   `json:"reviewed_for_client_names"`
		ReviewedForConfidentialContent bool   `json:"reviewed_for_confidential_content"`
	} `json:"provenance"`
	Name      string `json:"name"`
	ID        string `json:"id"`
	Method    string `json:"method"`
	Target    string `json:"target"`
	Body      string `json:"body"`
	Digest    string `json:"digest"`
	Input     string `json:"input"`
	Base      string `json:"base"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
	Source    string `json:"source"`
	Origin    string `json:"origin"`
}

func TestMembershipExample(t *testing.T) {
	doc, err := os.ReadFile("testdata/membership-signature.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.TrimSuffix(string(doc), "\n")
	r, err := http.NewRequestWithContext(t.Context(), "GET", "https://app.secruna.com/v1/device/membership", nil)
	if err != nil {
		t.Fatal(err)
	}
	got := signRequest(r, nil, "dev_01jd3m9x7k2q4w8e6r5t1y0v9z", testKey(), time.Unix(1795357865, 0))
	if got != want {
		t.Fatalf("base\ngot  %q\nwant %q", got, want)
	}
}
