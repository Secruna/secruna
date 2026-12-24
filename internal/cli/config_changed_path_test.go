// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"math/rand/v2"
	"path"
	"strings"
	"testing"
	"unicode"
)

// TestConfigChangedLimits checks the bounds of --config-changed: 202 paths
// and 1024 bytes pass; one path or one byte more, and a value that names no
// file, is a usage error that does not echo the value.
func TestConfigChangedLimits(t *testing.T) {
	t.Parallel()

	paths := func(n int) []string {
		out := make([]string, 0, n+1)
		for i := range n {
			out = append(out, fmt.Sprintf(".secruna/rules/probe-%03d.yaml", i))
		}
		return out
	}

	for _, tc := range []struct {
		name  string
		paths []string
		ok    bool
	}{
		{"202 paths", paths(202), true},
		{"203 paths", paths(203), false},
		{"1024 bytes", []string{"probe" + strings.Repeat("a", 1019)}, true},
		{"1025 bytes", []string{"probe" + strings.Repeat("a", 1020)}, false},
		{"last of the list is unsafe", append(paths(2), "../probe"), false},
		{"the repository itself", []string{"."}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := checkScanFlags(&scanFlags{scope: "repo", failOn: "high", configChanged: tc.paths})
			if (err == nil) != tc.ok {
				t.Fatalf("checkScanFlags: %v, want ok %v", err, tc.ok)
			}
			if err != nil && (!strings.Contains(err.Error(), "--config-changed") || strings.Contains(err.Error(), "probe")) {
				t.Errorf("error %q must name the flag, not the value", err)
			}
		})
	}
}

// TestRepoRelativeProperty builds paths from hostile parts with a fixed seed:
// every accepted path names an entry below the repository root, is within the
// length limit and holds no character that can break or reorder a report line.
func TestRepoRelativeProperty(t *testing.T) {
	t.Parallel()

	parts := []string{
		"a", ".secruna", "scan.yaml", "/", "/", "/", ".", "..", "//", "\\", ":", "C:", "~", " ", "\x00", "\n", "\r", "\t", "\x7f",
		"\u0085", "\u202e", "\u2066", "\u200b", "\u2028", "\u2029", "\U000e0041", "\xff", "\xc0\xaf", "é", strings.Repeat("b", 600),
	}
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: a fixed seed makes the generated paths reproducible.

	accepted := 0
	for range 50_000 {
		var b strings.Builder
		for range 1 + r.IntN(6) {
			b.WriteString(parts[r.IntN(len(parts))])
		}
		p := b.String()
		if !repoRelative(p) {
			continue
		}
		accepted++
		if len(p) > 1024 || path.Join("/repo", p) != "/repo/"+p {
			t.Fatalf("accepted %q, which is not a path below the root", p)
		}
		for _, c := range p {
			if c == unicode.ReplacementChar || c == '\\' || c == ':' || !unicode.IsPrint(c) {
				t.Fatalf("accepted %q with the character %U", p, c)
			}
		}
	}
	if accepted < 1000 {
		t.Fatalf("only %d generated paths were accepted; the property was hardly tested", accepted)
	}
}
