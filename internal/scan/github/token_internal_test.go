// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestTransportSendsTheTokenToTheAPIHostOnly checks the last line of the
// host restriction: whatever builds a request, the transport passes it on,
// with the token, only when it is for the configured host over https, and
// it never changes the caller's request.
func TestTransportSendsTheTokenToTheAPIHostOnly(t *testing.T) {
	t.Parallel()

	const value = "marker-51c2-not-a-real-credential"

	cred, err := readToken(func(string) (string, bool) { return value, true }, "")
	if err != nil {
		t.Fatalf("readToken: %v", err)
	}

	var passed []string

	g := guarded{host: "api.github.com", cred: cred, next: roundTrip(func(r *http.Request) (*http.Response, error) {
		passed = append(passed, r.URL.String()+" "+r.Header.Get("Authorization"))

		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	})}

	for _, u := range []string{
		"https://elsewhere.example.com/orgs/acme/repos", "http://api.github.com/orgs/acme/repos",
		"https://api.github.com.example.com/", "https://api.github.com:8443/", "https://api.github.com@elsewhere.example.com/",
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
		if err != nil {
			t.Fatalf("%s: %v", u, err)
		}

		res, err := g.RoundTrip(req)
		if !errors.Is(err, ErrHost) || res != nil {
			t.Errorf("%s: err = %v, want ErrHost and no answer", u, err)
		}

		if res != nil {
			_ = res.Body.Close()
		}
	}

	if len(passed) != 0 {
		t.Fatalf("requests for another host were passed on: %q", passed)
	}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.github.com/orgs/acme/repos", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}

	res, err := g.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}

	_ = res.Body.Close()

	if len(passed) != 1 || passed[0] != "https://api.github.com/orgs/acme/repos Bearer "+value || req.Header.Get("Authorization") != "" {
		t.Errorf("passed on %d requests; the caller's request has an Authorization header: %t", len(passed), req.Header.Get("Authorization") != "")
	}

	// No rendering of the values that hold the token shows it.
	if s := fmt.Sprintf("%v %+v %#v %v %+v %#v %s", cred, cred, cred, g, g, g, ErrToken); strings.Contains(s, value) {
		t.Errorf("a rendering of the credential holds the token")
	}
}
