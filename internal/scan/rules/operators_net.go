// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/hostclass"
)

// The operators on URLs and hosts (scan-engine §4.4). They read the text
// of the value only: no host name is resolved, and the package imports no
// net (TestOperatorsImportNoResolverOrFileSystem).

// The host classes of host_class.
const (
	hostLoopback    = "loopback"
	hostPrivate     = "private"
	hostSingleLabel = "single_label"
	hostPublic      = "public"
	hostUnparsed    = "unparsed"
)

// enumOperand returns a non-empty list operand whose items are all in names.
func enumOperand(raw Raw, names ...string) ([]string, bool) {
	want, ok := stringsOperand(raw, true)
	return want, ok && !slices.ContainsFunc(want, func(s string) bool { return !slices.Contains(names, s) })
}

// urlSchemeTest is url_scheme: a string with a URL scheme whose lower-case
// form is in the list. A string without a scheme is no URL, so F.
func urlSchemeTest(raw Raw) (opTest, bool, bool) {
	want, ok := stringsOperand(raw, true)
	return textTest(func(s string) verdict {
		scheme, _, found := strings.Cut(s, ":")
		return is(found && validScheme(scheme) && slices.Contains(want, asciiLower(scheme)))
	}), false, ok
}

// validScheme reports whether s is an RFC 3986 scheme.
func validScheme(s string) bool {
	for i, r := range s {
		letter := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		other := (r >= '0' && r <= '9') || r == '+' || r == '-' || r == '.'
		if !letter && (i == 0 || !other) {
			return false
		}
	}
	return s != ""
}

func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// hostClassTest is host_class: a URL or host string whose class is in the
// list.
func hostClassTest(raw Raw) (opTest, bool, bool) {
	want, ok := enumOperand(raw, hostLoopback, hostPrivate, hostSingleLabel, hostPublic, hostUnparsed)
	return textTest(func(s string) verdict { return is(slices.Contains(want, hostclass.Classify(s))) }), false, ok
}

// trustedHost reports whether the host of value (a URL or host[:port])
// matches a trusted_hosts entry: the same host, or with *. any host below
// it; an entry with a port matches that port only.
func trustedHost(entry, value string) bool {
	host, port, ok := hostclass.SplitHost(value)
	wildcard := strings.HasPrefix(entry, "*.")
	want, wantPort, entryOK := hostclass.SplitHost(strings.TrimPrefix(entry, "*."))
	switch {
	case !ok || !entryOK || (wantPort != "" && wantPort != port):
		return false
	case wildcard:
		return strings.HasSuffix(host, "."+want)
	}
	return host == want
}
