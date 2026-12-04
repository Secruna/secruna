// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"errors"
	"strconv"
	"strings"
)

var errSemver = errors.New("rules: not a Semantic Versioning 2.0.0 version")

// semver is a parsed Semantic Versioning 2.0.0 version; build metadata is
// dropped because it takes no part in precedence.
type semver struct {
	core [3]uint64
	pre  []string
}

// maxSemverLen bounds the input; npm limits versions to 256 characters.
const maxSemverLen = 256

// parseSemver parses MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD] strictly: no
// leading "v", no leading zeros in numeric identifiers, no empty identifiers.
func parseSemver(s string) (semver, error) {
	var v semver
	if s == "" || len(s) > maxSemverLen {
		return v, errSemver
	}
	s, build, hasBuild := strings.Cut(s, "+")
	if hasBuild && !validIdents(build, false) {
		return v, errSemver
	}
	s, pre, hasPre := strings.Cut(s, "-")
	if hasPre {
		if !validIdents(pre, true) {
			return v, errSemver
		}
		v.pre = strings.Split(pre, ".")
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return v, errSemver
	}
	for i, p := range parts {
		if !numeric(p) {
			return v, errSemver
		}
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return v, errSemver
		}
		v.core[i] = n
	}
	return v, nil
}

// numeric reports a numeric identifier: digits without a leading zero.
func numeric(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == "" && (s == "0" || s[0] != '0')
}

// validIdents checks dot-separated identifiers of [0-9A-Za-z-]; in a
// pre-release a numeric identifier has no leading zero.
func validIdents(s string, pre bool) bool {
	for _, id := range strings.Split(s, ".") {
		if id == "" || strings.Trim(id, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-") != "" {
			return false
		}
		if pre && strings.Trim(id, "0123456789") == "" && !numeric(id) {
			return false
		}
	}
	return true
}

// compareSemver orders two versions by Semantic Versioning 2.0.0 precedence
// (§11); an invalid version is an error, never an order.
func compareSemver(a, b string) (int, error) {
	x, err := parseSemver(a)
	if err != nil {
		return 0, err
	}
	y, err := parseSemver(b)
	if err != nil {
		return 0, err
	}
	if c := cmp.Or(cmp.Compare(x.core[0], y.core[0]), cmp.Compare(x.core[1], y.core[1]), cmp.Compare(x.core[2], y.core[2])); c != 0 {
		return c, nil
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

// compareIdent compares pre-release identifiers: numeric ones numerically
// and below alphanumeric ones, which compare in ASCII order.
func compareIdent(a, b string) int {
	an, bn := numeric(a), numeric(b)
	switch {
	case an && bn:
		return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
	case an:
		return -1
	case bn:
		return 1
	}
	return strings.Compare(a, b)
}
