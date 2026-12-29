// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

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

// TestFetchKeySetTLS runs FetchKeySet against a real TLS server on the loopback interface: a trusted certificate
// gives the text, an untrusted one an error before any request; a redirect of the server is not followed, and an
// answer that stops in the middle ends with the context. No case is retried.
func TestFetchKeySetTLS(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		trusted bool
		serve   func(w http.ResponseWriter, r *http.Request, cancel context.CancelFunc)
		want    string
		calls   int32
	}{
		{"answer", true, func(w http.ResponseWriter, _ *http.Request, _ context.CancelFunc) {
			_, _ = io.WriteString(w, `{"keys":[]}`)
		}, `{"keys":[]}`, 1},
		{"untrusted certificate", false, func(w http.ResponseWriter, _ *http.Request, _ context.CancelFunc) {
			_, _ = io.WriteString(w, `{"keys":[]}`)
		}, "", 0},
		{"redirect", true, func(w http.ResponseWriter, r *http.Request, _ context.CancelFunc) {
			http.Redirect(w, r, "/keys", http.StatusFound)
		}, "", 1},
		{"stalled body", true, func(w http.ResponseWriter, r *http.Request, cancel context.CancelFunc) {
			_, _ = io.WriteString(w, `{"keys"`)
			_ = http.NewResponseController(w).Flush()

			cancel()
			<-r.Context().Done()
		}, "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			var calls atomic.Int32

			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)

				if r.Method != http.MethodGet || r.URL.Path != KeySetPath || r.Header.Get("Authorization") != "" {
					t.Errorf("request %s %s, authorization %q", r.Method, r.URL, r.Header.Get("Authorization"))
				}

				tc.serve(w, r, cancel)
			}))
			server.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError) // the refused handshake
			server.StartTLS()
			t.Cleanup(server.Close)

			transport := &http.Transport{}
			if tc.trusted {
				transport = server.Client().Transport.(*http.Transport)
			}

			got, err := FetchKeySet(ctx, transport, server.URL)
			if string(got) != tc.want || (err == nil) != (tc.want != "") {
				t.Errorf("got %q, error %v; want %q", got, err, tc.want)
			}

			if calls.Load() != tc.calls {
				t.Errorf("%d requests, want %d", calls.Load(), tc.calls)
			}
		})
	}
}

// TestFetchKeySetTimeout: a host that never answers ends the download after 15 seconds of the test's fake clock.
func TestFetchKeySetTimeout(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		start := time.Now()

		_, err := FetchKeySet(t.Context(), silentTransport{}, "https://control.example.com")
		if took := time.Since(start); err == nil || took != 15*time.Second {
			t.Errorf("error %v after %s, want an error after 15s", err, took)
		}
	})
}

// TestFetchKeySetLateEnd: an answer whose body ends without an error only after the caller gave up, or after the 15
// seconds have passed, is refused: its text may be cut off.
func TestFetchKeySetLateEnd(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		late func(cancel context.CancelFunc)
	}{
		{"cancelled", func(cancel context.CancelFunc) { cancel() }},
		{"timed out", func(context.CancelFunc) { time.Sleep(16 * time.Second) }}, // of the fake clock
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				transport := lateEndTransport{late: func() { tc.late(cancel) }}

				got, err := FetchKeySet(ctx, transport, "https://control.example.com")
				if got != nil || err == nil {
					t.Errorf("got %q, error %v; want an error and no text", got, err)
				}
			})
		})
	}
}

// lateEndTransport answers with the start of a key set and calls late before the body ends without an error.
type lateEndTransport struct{ late func() }

func (l lateEndTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	body := io.MultiReader(bytes.NewReader([]byte(`{"keys"`)), lateEnd(l))

	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body), Header: http.Header{}, Request: r}, nil
}

// lateEnd is the end of the body of a lateEndTransport.
type lateEnd struct{ late func() }

func (l lateEnd) Read([]byte) (int, error) {
	l.late()

	return 0, io.EOF
}

// silentTransport never answers: it returns when the request is given up.
type silentTransport struct{}

func (silentTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()

	return nil, r.Context().Err()
}
