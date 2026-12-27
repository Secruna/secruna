// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package introspect

import (
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// The configuration scopes of a server definition. Project and local scope
// are files of a repository; user and managed scope are files that the user
// or an administrator wrote. Every other value is treated as project scope.
const (
	ScopeProject = "project"
	ScopeLocal   = "local"
	ScopeUser    = "user"
	ScopeManaged = "managed"
)

// CodeHeaderWithheld is the code of the diagnostic for a configured header
// that was not sent.
const CodeHeaderWithheld = "introspection_header_withheld"

// The reasons of a withheld header.
const (
	// ReasonScope: the value refers to a variable, the definition is not at
	// user or managed scope, and the user did not name the request's host.
	ReasonScope = "scope"
	// ReasonUnresolved: the value has a reference that Scan does not
	// resolve, or a variable that is not set and has no default.
	ReasonUnresolved = "unresolved"
	// ReasonInvalid: the name or the value, as written or as resolved, cannot
	// be sent as a configured header.
	ReasonInvalid = "invalid"
)

// Server is the part of an MCP server definition that decides its headers.
type Server struct {
	// Name is the name of the definition in its file.
	Name string
	// Scope is the scope of the file that defines the server.
	Scope string
	// Headers are the configured header values as written, by header name.
	// A header whose value a client takes from one variable (a header name
	// with a variable name) is passed as "${NAME}".
	Headers map[string]string
}

// HeaderOptions are the user's choices for configuration headers.
type HeaderOptions struct {
	// WithConfigHeaders is --introspect-with-config-headers. Without it no
	// configured header is sent.
	WithConfigHeaders bool
	// AllowHeaderHosts are the hosts of --allow-header-host: bare host
	// names, compared with the request's host without ASCII case and without
	// a trailing dot, or IP addresses. A name with other letters is compared
	// as written and not with its Punycode form. An entry with a scheme, a
	// port, a path or a wildcard matches no host.
	AllowHeaderHosts []string
	// LookupEnv reads a variable of Scan's environment. Without it no
	// reference resolves.
	LookupEnv func(name string) (string, bool)
}

// HeaderDiagnostic reports one configured header that was not sent. It
// carries the names from the configuration file and never a header value.
type HeaderDiagnostic struct {
	Code   string `json:"code"`
	Server string `json:"server"`
	Header string `json:"header"`
	Reason string `json:"reason"`
}

// variableName is the name of an environment variable in a reference.
var variableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ApplyConfigHeaders sets on req the configured headers of server that may
// be sent to the host of req, and returns one diagnostic per header it
// withheld, in header-name order. Of two configured names that differ only in
// case, the later one in byte order that may be sent sets the header.
//
// A value without "${" is sent as written. A value with "${" is resolved
// from the environment and sent only when the definition is at user or
// managed scope, or when the user named the host of req: a repository file
// must not be able to direct a variable of the user's environment to a
// server of its choosing. Otherwise the header is withheld and the
// environment is not read. A value that cannot be resolved in full is
// withheld as well, and so is a header whose name or value cannot be sent: the
// HTTP client would fail every request to the server for it. The decision is for the host of req only: a caller that
// follows a redirect to another host must not carry the headers along.
func ApplyConfigHeaders(req *http.Request, server Server, opts HeaderOptions) []HeaderDiagnostic {
	if !opts.WithConfigHeaders {
		return nil
	}

	names := make([]string, 0, len(server.Headers))
	for name := range server.Headers {
		names = append(names, name)
	}

	sort.Strings(names)

	trusted := server.Scope == ScopeUser || server.Scope == ScopeManaged ||
		(req.URL != nil && hostNamed(req.URL.Hostname(), opts.AllowHeaderHosts))

	var diags []HeaderDiagnostic

	for _, name := range names {
		value, reason := headerValue(name, server.Headers[name], trusted, opts.LookupEnv)
		if reason != "" {
			diags = append(diags, HeaderDiagnostic{
				Code: CodeHeaderWithheld, Server: server.Name, Header: name, Reason: reason,
			})

			continue
		}

		req.Header.Set(name, value)
	}

	return diags
}

// headerValue returns the value to send for a configured header, or the reason
// to withhold it. The environment is read only for a trusted definition.
func headerValue(name, value string, trusted bool, lookup func(string) (string, bool)) (sent, reason string) {
	if !validName(name) || isConnectionHeader(name) {
		return "", ReasonInvalid
	}

	if strings.Contains(value, "${") {
		if !trusted {
			return "", ReasonScope
		}

		resolved, ok := resolve(value, lookup)
		if !ok {
			return "", ReasonUnresolved
		}

		value = resolved
	}

	if !validValue(value) {
		return "", ReasonInvalid
	}

	return value, ""
}

// isConnectionHeader reports whether name is a header that belongs to the
// connection and not to the server definition. The HTTP client sets it itself:
// it leaves out a configured value without an error or, over HTTP/2, refuses
// the request.
func isConnectionHeader(name string) bool {
	switch http.CanonicalHeaderKey(name) {
	case "Connection", "Content-Length", "Host", "Keep-Alive", "Proxy-Connection", "Trailer", "Transfer-Encoding", "Upgrade":
		return true
	}

	return false
}

// validName reports whether name is a header name (a token of RFC 9110). The
// HTTP client fails the whole request for any other name.
func validName(name string) bool {
	return name != "" && !strings.ContainsFunc(name, func(r rune) bool {
		alphanumeric := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'

		return !alphanumeric && !strings.ContainsRune("!#$%&'*+-.^_`|~", r)
	})
}

// validValue reports whether value has no control character except the tab.
// The HTTP client fails the whole request for any other value.
func validValue(value string) bool {
	return !strings.ContainsFunc(value, func(r rune) bool { return r < ' ' && r != '\t' || r == 0x7f })
}

// hostNamed reports whether host is one of the hosts the user named.
func hostNamed(host string, allowed []string) bool {
	host = hostKey(host)

	return host != "" && slices.ContainsFunc(allowed, func(a string) bool { return hostKey(a) == host })
}

// hostKey returns the form in which two hosts are compared: an IPv6 address,
// with or without brackets, in its canonical text, and any other host without
// one trailing dot and with ASCII letters in lower case. Other letters stay
// as written: the HTTP client maps them by the IDNA rules, which differ from
// Unicode lower case (U+0130 does not become "i"), so folding them could
// match a host that the request does not go to.
func hostKey(host string) string {
	bare := host
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		bare = host[1 : len(host)-1]
	}

	if ip, err := netip.ParseAddr(bare); err == nil && ip.Is6() {
		return ip.String()
	}

	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}

		return r
	}, strings.TrimSuffix(host, "."))
}

// resolve replaces every ${NAME}, ${env:NAME} and ${NAME:-default} of value
// by the variable or, when it is not set, by the default; a variable that is
// set and empty is replaced by the empty text. It reports false
// when a reference has another form, is not closed, has a default that
// contains "$" or "{" (such as a nested reference), or names a variable that
// is not set and has no default. A resolved value is not expanded again.
func resolve(value string, lookup func(string) (string, bool)) (string, bool) {
	var b strings.Builder

	for {
		start := strings.Index(value, "${")
		if start < 0 {
			b.WriteString(value)

			return b.String(), true
		}

		end := strings.IndexByte(value[start:], '}')
		if end < 0 || lookup == nil {
			return "", false
		}

		name, def, hasDefault := strings.Cut(strings.TrimPrefix(value[start+2:start+end], "env:"), ":-")
		if !variableName.MatchString(name) || strings.ContainsAny(def, "${") {
			return "", false
		}

		v, ok := lookup(name)
		if !ok {
			if !hasDefault {
				return "", false
			}

			v = def
		}

		b.WriteString(value[:start])
		b.WriteString(v)

		value = value[start+end+1:]
	}
}
