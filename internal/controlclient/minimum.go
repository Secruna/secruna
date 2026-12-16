// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"errors"
	"strconv"
	"strings"
)

// validGuardVersion reports whether v is a semantic version (MAJOR.MINOR.PATCH,
// optional -prerelease and +build identifiers). It is hand-written rather than a
// package-level regexp so that loading the package does no work on the hook path.
func validGuardVersion(v string) bool {
	rest, build, hasBuild := strings.Cut(v, "+")
	if hasBuild && !validIdentifiers(build) {
		return false
	}
	core, pre, hasPre := strings.Cut(rest, "-")
	if hasPre && !validIdentifiers(pre) {
		return false
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" || (len(p) > 1 && p[0] == '0') {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

func validIdentifiers(s string) bool {
	for _, id := range strings.Split(s, ".") {
		if id == "" {
			return false
		}
		for i := 0; i < len(id); i++ {
			c := id[i]
			switch {
			case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '-':
			default:
				return false
			}
		}
	}
	return true
}

// BelowGuardMinimum compares the binary with the organisation's release minimum.
// Unknown binary versions count as below minimum; malformed minimum settings are an error.
func BelowGuardMinimum(version, minimum string) (bool, error) {
	parse := func(v string) ([3]uint64, bool) {
		var parts [3]uint64
		if len(v) > 128 || !validGuardVersion(v) {
			return parts, false
		}
		core, _, _ := strings.Cut(v, "+")
		core, _, _ = strings.Cut(core, "-")
		for i, s := range strings.Split(core, ".") {
			n, err := strconv.ParseUint(s, 10, 32)
			if err != nil {
				return parts, false
			}
			parts[i] = n
		}
		return parts, true
	}
	low, ok := parse(minimum)
	if !ok || strings.ContainsAny(minimum, "-+") {
		return false, errors.New("controlclient: invalid minimum Guard version")
	}
	version = strings.TrimPrefix(version, "v")
	got, ok := parse(version)
	if !ok {
		return true, nil
	}
	for i := range got {
		if got[i] != low[i] {
			return got[i] < low[i], nil
		}
	}
	core, _, _ := strings.Cut(version, "+")
	return strings.Contains(core, "-"), nil
}
