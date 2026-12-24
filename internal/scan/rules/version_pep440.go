// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"errors"
	"regexp"
	"strings"
	"sync"
)

var errPEP440 = errors.New("rules: not a PEP 440 version")

// maxVersionLen bounds a PyPI or NuGet version string.
const maxVersionLen = 256

// pep440Pattern is the version pattern of the PEP 440 specification
// (appendix "Parsing version strings with regular expressions"), with the
// normalisations it permits: case, "v" prefix, spellings and separators.
// It compiles on first use, not at initialisation (guard-runtime §2.1
// rule 3).
var pep440Pattern = sync.OnceValues(func() (*regexp.Regexp, error) { //nolint:gochecknoglobals // immutable, compiled once
	return regexp.Compile(pep440Expr)
})

const pep440Expr = `^(?i)v?` +
	`(?:([0-9]+)!)?` + // 1 epoch
	`([0-9]+(?:\.[0-9]+)*)` + // 2 release
	`(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?([0-9]+)?)?` + // 3, 4 pre
	`(?:-([0-9]+)|[-_.]?(post|rev|r)[-_.]?([0-9]+)?)?` + // 5 implicit post, 6, 7 post
	`(?:[-_.]?(dev)[-_.]?([0-9]+)?)?` + // 8, 9 dev
	`(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$` // 10 local

// Ranks of the pre-release phase; preDevOnly sorts a release with only a
// dev segment before its pre-releases, preNone after them.
const (
	preDevOnly = iota
	preA
	preB
	preRC
	preNone
)

// pep440 is the comparison key of a version. Numbers are decimal strings
// without leading zeros, compared by length and then lexically, so no value
// overflows.
type pep440 struct {
	epoch   string
	release []string // trailing zeros removed
	pre     int
	preN    string
	hasPost bool
	post    string
	hasDev  bool
	dev     string
	local   []string // lower case
}

// pep440Space is the leading and trailing white space PEP 440 ignores.
const pep440Space = " \t\n\r\f\v"

// parsePEP440 parses a public or local version identifier of PEP 440.
func parsePEP440(s string) (pep440, error) {
	var v pep440
	if len(s) > maxVersionLen {
		return v, errPEP440
	}
	re, err := pep440Pattern()
	if err != nil {
		return v, errPEP440
	}
	m := re.FindStringSubmatch(strings.Trim(s, pep440Space))
	if m == nil {
		return v, errPEP440
	}
	v.epoch = decimal(m[1])
	for _, p := range strings.Split(m[2], ".") {
		v.release = append(v.release, decimal(p))
	}
	for len(v.release) > 0 && v.release[len(v.release)-1] == "0" {
		v.release = v.release[:len(v.release)-1]
	}
	switch strings.ToLower(m[3]) {
	case "":
		v.pre = preNone
	case "a", "alpha":
		v.pre = preA
	case "b", "beta":
		v.pre = preB
	default: // c, rc, pre, preview
		v.pre = preRC
	}
	v.preN = decimal(m[4])
	v.hasPost, v.post = m[5] != "" || m[6] != "", decimal(m[5]+m[7])
	v.hasDev, v.dev = m[8] != "", decimal(m[9])
	if v.hasDev && v.pre == preNone && !v.hasPost {
		v.pre = preDevOnly
	}
	if m[10] != "" {
		v.local = strings.FieldsFunc(strings.ToLower(m[10]), func(r rune) bool { return r == '-' || r == '_' || r == '.' })
	}
	return v, nil
}

// decimal drops leading zeros; "" (an implicit number) is "0".
func decimal(s string) string {
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}

// compareDecimal orders decimal strings without leading zeros.
func compareDecimal(a, b string) int {
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

// comparePEP440 orders two versions as PEP 440 does; an invalid version is
// an error, never an order.
func comparePEP440(a, b string) (int, error) {
	x, err := parsePEP440(a)
	if err != nil {
		return 0, err
	}
	y, err := parsePEP440(b)
	if err != nil {
		return 0, err
	}
	if c := compareDecimal(x.epoch, y.epoch); c != 0 {
		return c, nil
	}
	for i := range max(len(x.release), len(y.release)) {
		if c := compareDecimal(segment(x.release, i), segment(y.release, i)); c != 0 {
			return c, nil
		}
	}
	return cmp.Or(
		cmp.Compare(x.pre, y.pre), compareDecimal(x.preN, y.preN),
		compareOptional(x.hasPost, y.hasPost, false), compareDecimal(x.post, y.post),
		compareOptional(x.hasDev, y.hasDev, true), compareDecimal(x.dev, y.dev),
		compareLocal(x.local, y.local),
	), nil
}

func segment(r []string, i int) string {
	if i < len(r) {
		return r[i]
	}
	return "0"
}

// compareOptional orders presence of a segment: an absent segment sorts
// last when absentLast, first otherwise; equal presence is 0.
func compareOptional(a, b, absentLast bool) int {
	if a == b {
		return 0
	}
	if a != absentLast {
		return 1
	}
	return -1
}

// compareLocal orders local segments: none first; numeric segments
// numerically and above alphanumeric ones; a prefix before its extension.
func compareLocal(a, b []string) int {
	for i := range min(len(a), len(b)) {
		an, bn := strings.Trim(a[i], "0123456789") == "", strings.Trim(b[i], "0123456789") == ""
		var c int
		switch {
		case an && bn:
			c = compareDecimal(decimal(a[i]), decimal(b[i]))
		case an:
			c = 1
		case bn:
			c = -1
		default:
			c = strings.Compare(a[i], b[i])
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a), len(b))
}
