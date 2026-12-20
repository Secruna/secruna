// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/secruna/secruna/pkg/sign"
)

// keySetTransport is a scripted transport that records the requests it gets.
type keySetTransport struct {
	status   int
	body     []byte
	err      error
	requests []string
}

func (k *keySetTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	k.requests = append(k.requests, r.Method+" "+r.URL.String())
	if k.err != nil {
		return nil, k.err
	}

	header := http.Header{"Location": []string{"https://other.example.com/keys"}}

	return &http.Response{StatusCode: k.status, Body: io.NopCloser(bytes.NewReader(k.body)), Header: header, Request: r}, nil
}

// TestFetchKeySet: one GET of the documented path on an HTTPS origin returns the answer; a redirect is not
// followed, and a status other than 200, an answer over the key-set limit, a transport error and an origin that
// is not HTTPS give an error and no text. No case sends more than one request.
func TestFetchKeySet(t *testing.T) {
	t.Parallel()

	const origin = "https://control.example.com"

	for _, tc := range []struct {
		name      string
		origin    string
		transport keySetTransport
		want      string
		requests  int
	}{
		{"answer", origin, keySetTransport{status: http.StatusOK, body: []byte(`{"keys":[]}`)}, `{"keys":[]}`, 1},
		{"redirect", origin, keySetTransport{status: http.StatusFound, body: []byte(`{}`)}, "", 1},
		{"not found", origin, keySetTransport{status: http.StatusNotFound, body: []byte(`{}`)}, "", 1},
		{"too large", origin, keySetTransport{status: http.StatusOK, body: make([]byte, sign.MaxKeySetBytes+1)}, "", 1},
		{"transport error", origin, keySetTransport{err: errors.New("refused")}, "", 1},
		{"plain HTTP origin", "http://control.example.com", keySetTransport{status: http.StatusOK, body: []byte(`{}`)}, "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := FetchKeySet(t.Context(), &tc.transport, tc.origin)
			if string(got) != tc.want || (err == nil) != (tc.want != "") {
				t.Errorf("got %q, error %v; want %q", got, err, tc.want)
			}

			if len(tc.transport.requests) != tc.requests {
				t.Errorf("requests %v, want %d", tc.transport.requests, tc.requests)
			}

			if tc.requests == 1 && tc.transport.requests[0] != "GET "+origin+KeySetPath {
				t.Errorf("request %q", tc.transport.requests[0])
			}
		})
	}
}
