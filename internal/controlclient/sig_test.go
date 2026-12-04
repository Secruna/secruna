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
	count := 0
	for rows.Scan() {
		var v struct{ Name, Method, Target, Body, Digest, Input, Base string }
		if err := json.Unmarshal(rows.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		if v.Name == "" {
			continue
		}
		count++
		t.Run(v.Name, func(t *testing.T) {
			r, err := http.NewRequestWithContext(t.Context(), v.Method, v.Target, strings.NewReader(v.Body))
			if err != nil {
				t.Fatal(err)
			}
			base := applySignature(r, []byte(v.Body), testKey(), strings.TrimPrefix(v.Input, "sig1="))
			if base != v.Base || r.Header.Get("Content-Digest") != v.Digest || r.Header.Get("Signature-Input") != v.Input {
				t.Fatalf("vector mismatch: %q", base)
			}
			want := "sig1=:" + base64.StdEncoding.EncodeToString(ed25519.Sign(testKey(), []byte(v.Base))) + ":"
			if r.Header.Get("Signature") != want {
				t.Fatal("signature differs from server conformance input")
			}
		})
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("vectors=%d", count)
	}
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
