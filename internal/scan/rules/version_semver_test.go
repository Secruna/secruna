// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"regexp"
	"testing"
)

// TestSemverPrecedence: the ordering examples of Semantic Versioning 2.0.0
// §11 (normal versions, pre-releases, build metadata ignored) hold for every
// adjacent pair, both ways, and over the whole chain.
func TestSemverPrecedence(t *testing.T) {
	chains := [][]string{
		{"1.0.0", "2.0.0", "2.1.0", "2.1.1"},
		{
			"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta",
			"1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0",
		},
		{"0.9.9", "1.0.15", "1.0.16-0", "1.0.16", "1.10.0"},
		{"1.0.0-1", "1.0.0-2", "1.0.0-10", "1.0.0-a"},
		{"1.0.0-alpha", "1.0.0-alpha.0", "1.0.0-alpha.0.0"},
	}
	for _, chain := range chains {
		for i := range chain {
			for j := range chain {
				got, err := compareSemver(chain[i], chain[j])
				if err != nil {
					t.Fatalf("compareSemver(%q, %q): %v", chain[i], chain[j], err)
				}
				want := 0
				switch {
				case i < j:
					want = -1
				case i > j:
					want = 1
				}
				if got != want {
					t.Errorf("compareSemver(%q, %q) = %d, want %d", chain[i], chain[j], got, want)
				}
			}
		}
	}
}

// TestSemverEqualAndBuild: build metadata does not take part in precedence.
func TestSemverEqualAndBuild(t *testing.T) {
	for _, tc := range [][2]string{
		{"1.0.0+20130313144700", "1.0.0"},
		{"1.0.0-beta+exp.sha.5114f85", "1.0.0-beta"},
		{"1.0.0-alpha+001", "1.0.0-alpha+002"},
	} {
		got, err := compareSemver(tc[0], tc[1])
		if err != nil || got != 0 {
			t.Errorf("compareSemver(%q, %q) = %d, %v; want 0, nil", tc[0], tc[1], got, err)
		}
	}
}

// FuzzCompareSemver: any input is an order or an error, never a panic; an
// order is antisymmetric and equal to itself. A client version follows the
// client scheme only as plain MAJOR.MINOR.PATCH; any other string is "version
// not recognised", never affected and never clean.
func FuzzCompareSemver(f *testing.F) {
	plain := regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	for _, s := range []string{"1.0.0", "1.0.0-alpha.1", "1.0.0-beta.11+b", "1.0.0+b", "2.1.0-dev+local", "01.0.0", "1.0.0-", ""} {
		f.Add(s, "1.0.0-rc.1")
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		ab, errA := compareSemver(a, b)
		ba, errB := compareSemver(b, a)
		if (errA == nil) != (errB == nil) {
			t.Fatalf("compareSemver(%q, %q) errors differ by argument order", a, b)
		}
		if errA == nil && ab != -ba {
			t.Fatalf("compareSemver(%q, %q) = %d, reversed %d", a, b, ab, ba)
		}
		if self, err := compareSemver(a, a); err == nil && self != 0 {
			t.Fatalf("compareSemver(%q, itself) = %d", a, self)
		}
		recognised := clientScheme(a)
		if recognised && !plain.MatchString(a) {
			t.Fatalf("clientScheme(%q) accepted a version that is not MAJOR.MINOR.PATCH", a)
		}
		result, judged := judgeClientVersion(a, ClientAdvisory{AdvisoryID: "CVE-2025-0001", FixedIn: "1.0.0"})
		if !judged || (result == resultNotRecognised) == recognised {
			t.Fatalf("judgeClientVersion(%q) = %q, %t with recognised %t", a, result, judged, recognised)
		}
	})
}

// TestSemverInvalid: what Semantic Versioning 2.0.0 does not allow is an
// error, never an order (fail closed: the caller reports not assessed).
func TestSemverInvalid(t *testing.T) {
	for _, v := range []string{
		"", "1", "1.0", "1.0.0.0", "v1.0.0", "01.0.0", "1.01.0", "1.0.01", "1.0.0-", "1.0.0-01",
		"1.0.0-alpha..1", "1.0.0+", "1.0.0-al_pha", "latest", "^1.0.0", "1.x", "-1.0.0", "1.0.0 ",
		"99999999999999999999.0.0",
	} {
		if _, err := compareSemver(v, "1.0.0"); err == nil {
			t.Errorf("compareSemver(%q, 1.0.0) accepted an invalid version", v)
		}
		if _, err := compareSemver("1.0.0", v); err == nil {
			t.Errorf("compareSemver(1.0.0, %q) accepted an invalid version", v)
		}
	}
}
