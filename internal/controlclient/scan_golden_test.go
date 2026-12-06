// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
)

const scanGolden = "testdata/scan-upload-request.golden"

// renderScanRequest writes a request as the golden file holds it: the request line, every header sorted by name
// with one value each, a blank line and the base64 of the body.
func renderScanRequest(r *http.Request, body []byte) string {
	var b strings.Builder
	b.WriteString(r.Method + " " + r.URL.String() + "\n")
	names := make([]string, 0, len(r.Header))
	for name := range r.Header {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		for _, v := range r.Header.Values(name) {
			b.WriteString(name + ": " + v + "\n")
		}
	}
	b.WriteString("\n" + base64.StdEncoding.EncodeToString(body) + "\n")
	return b.String()
}

// TestScanUploadRequestGolden pins the exact signed request SendScan sends for the gzip of the published upload
// example (seed-7 test key, fixed clock). The server's handler test replays these bytes through its real signature
// verifier and gzip decoder, so a change on either side of the wire fails one of the two tests.
func TestScanUploadRequestGolden(t *testing.T) {
	example, err := os.ReadFile("../../docs/examples/scan/upload-request.json")
	if err != nil {
		t.Fatal(err)
	}
	golden, err := os.ReadFile(scanGolden)
	var body []byte
	switch {
	case errors.Is(err, fs.ErrNotExist):
		body = gzipped(t, example)
	case err != nil:
		t.Fatal(err)
	default:
		_, b64, ok := strings.Cut(string(golden), "\n\n")
		if body, err = base64.StdEncoding.DecodeString(strings.TrimSpace(b64)); !ok || err != nil {
			t.Fatalf("golden body: %v", err)
		}
	}
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := io.ReadAll(zr); err != nil || !bytes.Equal(plain, example) {
		t.Fatalf("the golden body does not decompress to the published upload example: %v", err)
	}
	var got string
	cfg := config(t)
	cfg.Transport = handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent, _ := io.ReadAll(r.Body)
		got = renderScanRequest(r, sent)
		w.WriteHeader(201)
		_, _ = io.WriteString(w, `{"id":"scn_00000000000000000000000001","findings":8}`)
	})}
	c, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SendScan(t.Context(), ScanUpload{ClientScanID: "0193f1a2-7c4e-7d10-8b2a-5e6f7a8b9c0d", Gzip: body}); err != nil {
		t.Fatal(err)
	}
	if golden == nil {
		t.Fatalf("%s is missing; the request to pin:\n%s", scanGolden, got)
	}
	if got != string(golden) {
		t.Fatalf("the signed scan upload request differs from %s; got:\n%s", scanGolden, got)
	}
}
