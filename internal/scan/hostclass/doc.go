// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package hostclass implements offline host classification (scan-engine §4.4).
package hostclass

import (
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// Host classes are computed from literal addresses and names without DNS.
const (
	Loopback    = "loopback"
	Private     = "private"
	SingleLabel = "single_label"
	Public      = "public"
	Unparsed    = "unparsed"
)

// Classify classifies a URL or a host (with an optional port) as loopback
// (localhost, 127.0.0.0/8, ::1), private (RFC 1918, fc00::/7,
// 169.254.0.0/16, .local, .internal, .lan), single_label, public or
// unparsed. A name made only of digits and dots that is no IP address is
// unparsed, because resolvers read it as an address.
func Classify(s string) string {
	host, _, ok := SplitHost(s)
	if !ok {
		return Unparsed
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		b := addr.As16()
		switch {
		case addr.IsLoopback():
			return Loopback
		case addr.IsPrivate(), addr.Is4() && b[12] == 169 && b[13] == 254:
			return Private
		}
		return Public
	}
	labels := strings.Split(host, ".")
	last := labels[len(labels)-1]
	if len(host) > 253 || strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x") ||
		slices.ContainsFunc(labels, func(l string) bool {
			return l == "" || len(l) > 63 || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-_") != ""
		}) {
		return Unparsed
	}
	switch {
	case host == "localhost":
		return Loopback
	case strings.HasSuffix(host, ".local"), strings.HasSuffix(host, ".internal"), strings.HasSuffix(host, ".lan"):
		return Private
	case len(labels) == 1:
		return SingleLabel
	}
	return Public
}

// SplitHost returns the lower-case host, without brackets and one trailing
// dot, and the port of a URL (scheme://…) or of host[:port]. ok is false
// when there is no host.
func SplitHost(s string) (host, port string, ok bool) {
	if addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")); err == nil {
		return addr.String(), "", true
	}
	if !strings.Contains(s, "://") {
		s = "//" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", "", false
	}
	host = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	return host, u.Port(), host != ""
}
