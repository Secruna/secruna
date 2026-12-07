// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"errors"
	"net/http"
	"strings"
)

// DefaultEnv names the environment variable the token is read from when
// the configuration names no other.
const DefaultEnv = "GITHUB_TOKEN"

// maxRedirects bounds a chain of redirects on the API host.
const maxRedirects = 5

// writeWarning is the text of the read-only warning. It repeats nothing of
// the answer that caused it.
const writeWarning = "the GitHub token has scopes that allow writing; " +
	"read-only access to repository metadata and contents is sufficient for the scan"

// Errors of the token and of the host restriction.
var (
	// ErrToken means that no usable token is in the named environment
	// variable. The text never holds the value.
	ErrToken = errors.New("github: the token environment variable is unset, empty or not printable ASCII")
	// ErrHost means that an address is not on the one configured API host.
	ErrHost = errors.New("github: the address is not on the configured API host " +
		"(https://api.github.com or https://<host>/api/v3)")
	// ErrRedirect means that an answer redirected to another host, or too often.
	ErrRedirect = errors.New("github: redirect from the API host to another host refused")
)

// credential keeps the token inside a function value, where formatting
// verbs, encoders and reflection cannot read it. Its only use is to set the
// Authorization header of a request.
type credential struct {
	set func(http.Header)
}

// readToken reads the token from the variable name (DefaultEnv when
// empty) through lookup. There is no other source.
func readToken(lookup func(string) (string, bool), name string) (credential, error) {
	if lookup == nil {
		return credential{}, ErrToken
	}

	if name == "" {
		name = DefaultEnv
	}

	v, ok := lookup(name)
	if !ok || v == "" || strings.ContainsFunc(v, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return credential{}, ErrToken
	}

	return credential{set: func(h http.Header) { h.Set("Authorization", "Bearer "+v) }}, nil
}

// writeScopes reports whether the X-OAuth-Scopes header of an answer lists
// a scope that grants more than reading: any scope outside "read:...".
// GitHub sends the header for classic tokens only; without it nothing is
// known and nothing is reported.
func writeScopes(h http.Header) bool {
	for s := range strings.SplitSeq(h.Get("X-OAuth-Scopes"), ",") {
		if s = strings.TrimSpace(s); s != "" && !strings.HasPrefix(s, "read:") {
			return true
		}
	}

	return false
}

// guarded is the client's only transport. It refuses a request that is not
// for the configured API host and adds the token to every other one, so the
// token cannot reach a second host whatever an answer says.
type guarded struct {
	host string // host[:port]; the scheme is always https
	cred credential
	next http.RoundTripper
}

func (g guarded) onHost(r *http.Request) bool {
	return r.URL.Scheme == "https" && r.URL.Host == g.host
}

// RoundTrip implements http.RoundTripper.
func (g guarded) RoundTrip(r *http.Request) (*http.Response, error) {
	if !g.onHost(r) {
		return nil, ErrHost
	}

	r = r.Clone(r.Context())
	g.cred.set(r.Header)

	return g.next.RoundTrip(r)
}

// checkRedirect is the http.Client.CheckRedirect of the client.
func (g guarded) checkRedirect(r *http.Request, via []*http.Request) error {
	if !g.onHost(r) || len(via) > maxRedirects {
		return ErrRedirect
	}

	return nil
}
