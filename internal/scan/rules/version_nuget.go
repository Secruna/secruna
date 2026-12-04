// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"errors"
	"strconv"
	"strings"
)

var errNuGet = errors.New("rules: not a NuGet version")

// nuget is a parsed NuGet version: up to four numeric parts (missing ones
// are zero) and pre-release labels in lower case; metadata is dropped
// because it takes no part in the order.
type nuget struct {
	parts [4]int64
	pre   []string
}

// parseNuGet parses Major[.Minor[.Patch[.Revision]]][-Labels][+Metadata] as
// NuGet does: numeric parts are 0 to 2147483647 and may have leading zeros;
// labels and metadata are dot-separated [0-9A-Za-z-] identifiers; a numeric
// label has no leading zero.
func parseNuGet(s string) (nuget, error) {
	var v nuget
	if s == "" || len(s) > maxVersionLen {
		return v, errNuGet
	}
	s, meta, hasMeta := strings.Cut(s, "+")
	if hasMeta && !validIdents(meta, false) {
		return v, errNuGet
	}
	s, pre, hasPre := strings.Cut(s, "-")
	if hasPre {
		if !validIdents(pre, true) {
			return v, errNuGet
		}
		v.pre = strings.Split(strings.ToLower(pre), ".")
	}
	parts := strings.Split(s, ".")
	if len(parts) > len(v.parts) {
		return v, errNuGet
	}
	for i, p := range parts {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return v, errNuGet
		}
		n, err := strconv.ParseInt(p, 10, 32)
		if err != nil {
			return v, errNuGet
		}
		v.parts[i] = n
	}
	return v, nil
}

// compareNuGet orders two versions by NuGet version ordering: numeric
// parts, then a release above its pre-releases, then labels compared
// case-insensitively (numeric ones numerically and below alphanumeric
// ones), a prefix before its extension. An invalid version is an error.
func compareNuGet(a, b string) (int, error) {
	x, err := parseNuGet(a)
	if err != nil {
		return 0, err
	}
	y, err := parseNuGet(b)
	if err != nil {
		return 0, err
	}
	for i := range x.parts {
		if c := cmp.Compare(x.parts[i], y.parts[i]); c != 0 {
			return c, nil
		}
	}
	switch {
	case len(x.pre) == 0 && len(y.pre) == 0:
		return 0, nil
	case len(x.pre) == 0:
		return 1, nil
	case len(y.pre) == 0:
		return -1, nil
	}
	for i := range min(len(x.pre), len(y.pre)) {
		if c := compareIdent(x.pre[i], y.pre[i]); c != 0 {
			return c, nil
		}
	}
	return cmp.Compare(len(x.pre), len(y.pre)), nil
}
