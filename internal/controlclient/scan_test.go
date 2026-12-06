// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
)

const testScanID = "01936f4e-7a00-7000-8000-000000000001"

func gzipped(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestSendScan: the scan upload is signed over the gzip bytes as sent, carries Content-Encoding gzip and the
// client scan id as Idempotency-Key, and maps 201, 200 (replay), 400, 409 and 413 (scan-engine §10.5).
func TestSendScan(t *testing.T) {
	body := gzipped(t, []byte(`{"client_scan_id":"`+testScanID+`","scan":{}}`))
	for _, tc := range []struct {
		name, reply string
		status      int
		want        ScanReceipt
		err         error
	}{
		{"created", `{"id":"scn_00000000000000000000000001","findings":8}`, 201, ScanReceipt{ID: "scn_00000000000000000000000001"}, nil},
		{"replay", `{"id":"scn_00000000000000000000000001","findings":8}`, 200, ScanReceipt{ID: "scn_00000000000000000000000001", Replay: true}, nil},
		{"invalid", `{"code":"scan.invalid_schema"}`, 400, ScanReceipt{}, ErrScanRejected},
		{"conflict", `{"code":"scan.idempotency_conflict"}`, 409, ScanReceipt{}, ErrScanConflict},
		{"too large", `{"code":"scan.too_large"}`, 413, ScanReceipt{}, ErrScanTooLarge},
		{"no scan id", `{"id":"dev_00000000000000000000000001"}`, 201, ScanReceipt{}, errors.New("any")},
		{"server error", `{"code":"internal"}`, 503, ScanReceipt{}, errors.New("any")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			cfg := config(t)
			cfg.Transport = handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				got, _ := io.ReadAll(r.Body)
				digest := sha256.Sum256(got)
				switch {
				case r.Method != "POST" || r.URL.Path != "/v1/device/scans":
					t.Errorf("target %s %s", r.Method, r.URL.Path)
				case !bytes.Equal(got, body):
					t.Error("the body is not the gzip bytes as given")
				case r.Header.Get("Content-Encoding") != "gzip" || r.Header.Get("Content-Type") != "application/json; charset=utf-8":
					t.Error("content headers")
				case r.Header.Get("Idempotency-Key") != testScanID:
					t.Error("idempotency key is not the client scan id")
				case r.Header.Get("Content-Digest") != "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":":
					t.Error("the digest does not cover the compressed bytes")
				case r.Header.Get("Signature") == "":
					t.Error("unsigned")
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.reply)
			})}
			c, err := New(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.SendScan(t.Context(), ScanUpload{ClientScanID: testScanID, Gzip: body})
			if calls.Load() != 1 {
				t.Fatalf("calls = %d", calls.Load())
			}
			switch {
			case tc.err == nil && (err != nil || got != tc.want):
				t.Fatalf("got %+v, %v; want %+v", got, err, tc.want)
			case tc.err != nil && err == nil:
				t.Fatalf("got %+v, want an error", got)
			case tc.err != nil && tc.err.Error() != "any" && !errors.Is(err, tc.err):
				t.Fatalf("error %v, want %v", err, tc.err)
			case tc.err != nil && got != (ScanReceipt{}):
				t.Fatalf("receipt %+v with an error", got)
			}
		})
	}
}

// TestSendScanRefusesLocally: a request the server would refuse is never sent.
func TestSendScanRefusesLocally(t *testing.T) {
	body := gzipped(t, []byte(`{}`))
	for _, tc := range []struct {
		name string
		in   ScanUpload
		err  error
	}{
		{"version 4 id", ScanUpload{ClientScanID: "01936f4e-7a00-4000-8000-000000000001", Gzip: body}, nil},
		{"no id", ScanUpload{Gzip: body}, nil},
		{"empty body", ScanUpload{ClientScanID: testScanID}, nil},
		{"not gzip", ScanUpload{ClientScanID: testScanID, Gzip: []byte(`{"scan":{}}`)}, nil},
		{"compressed body over 2 MiB", ScanUpload{ClientScanID: testScanID, Gzip: append(append([]byte{}, body...), make([]byte, 2<<20)...)}, ErrScanTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			cfg := config(t)
			cfg.Transport = handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(201)
			})}
			c, err := New(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.SendScan(t.Context(), tc.in)
			if err == nil || calls.Load() != 0 {
				t.Fatalf("err %v, calls %d", err, calls.Load())
			}
			if tc.err != nil && !errors.Is(err, tc.err) {
				t.Fatalf("error %v, want %v", err, tc.err)
			}
		})
	}
}
