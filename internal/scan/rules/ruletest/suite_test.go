// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/secruna/secruna/internal/scan/rules"
)

// suiteRule returns a rule SCN-999 with tp true_positive and tn
// true_negative cases, and an fs with one directory per case.
func suiteRule(tp, tn int) (*rules.Rule, fstest.MapFS) {
	r := &rules.Rule{ID: "SCN-999"}
	fsys := fstest.MapFS{"SCN-999.yaml": {Data: []byte("id: SCN-999\n")}}
	add := func(prefix, kind string, n int) {
		for i := 1; i <= n; i++ {
			name := prefix + "-" + string(rune('0'+i)) + "-case"
			r.Tests = append(r.Tests, rules.Test{Case: name, Kind: kind, Description: name})
			fsys["SCN-999.tests/"+name+"/expected.json"] = &fstest.MapFile{Data: []byte("[]")}
		}
	}
	add("tp", KindTruePositive, tp)
	add("tn", KindTrueNegative, tn)
	return r, fsys
}

// TestCheckSuite is the negative control of the listing and count checks
// (criteria 2 and 3): a removed directory, an unlisted directory and too few
// cases of either kind fail with the case name or the count rule; a
// complete suite passes.
func TestCheckSuite(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		tp    int
		tn    int
		edit  func(*rules.Rule, fstest.MapFS)
		wants []string // "" means no error
	}{
		{name: "complete", tp: 3, tn: 3, wants: []string{""}},
		{
			name: "removed directory", tp: 3, tn: 3,
			edit:  func(_ *rules.Rule, f fstest.MapFS) { delete(f, "SCN-999.tests/tp-2-case/expected.json") },
			wants: []string{"tp-2-case"},
		},
		{
			name: "unlisted directory", tp: 3, tn: 3,
			edit: func(_ *rules.Rule, f fstest.MapFS) {
				f["SCN-999.tests/tn-9-unlisted/tree/.mcp.json"] = &fstest.MapFile{Data: []byte("{}")}
			},
			wants: []string{"tn-9-unlisted"},
		},
		{name: "two true positives", tp: 2, tn: 3, wants: []string{"needs at least 3 true_positive cases"}},
		{name: "two true negatives", tp: 3, tn: 2, wants: []string{"needs at least 3 true_negative cases"}},
		{
			name: "unknown kind", tp: 3, tn: 3,
			edit: func(r *rules.Rule, _ fstest.MapFS) {
				r.Tests[0].Kind = "maybe"
			},
			wants: []string{"tp-1-case", "needs at least 3 true_positive cases"},
		},
		{
			name: "listed twice", tp: 3, tn: 3,
			edit:  func(r *rules.Rule, _ fstest.MapFS) { r.Tests = append(r.Tests, r.Tests[0]) },
			wants: []string{"tp-1-case"},
		},
		{
			name: "file instead of directory", tp: 3, tn: 3,
			edit: func(_ *rules.Rule, f fstest.MapFS) {
				f["SCN-999.tests/stray.txt"] = &fstest.MapFile{Data: []byte("x")}
			},
			wants: []string{"stray.txt"},
		},
		{
			name: "no tests directory", tp: 3, tn: 3,
			edit: func(_ *rules.Rule, f fstest.MapFS) {
				for k := range f {
					if strings.HasPrefix(k, "SCN-999.tests/") {
						delete(f, k)
					}
				}
			},
			wants: []string{"tp-1-case", "tn-3-case"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, fsys := suiteRule(tc.tp, tc.tn)
			if tc.edit != nil {
				tc.edit(r, fsys)
			}
			err := CheckSuite(fsys, r)
			for _, want := range tc.wants {
				switch {
				case want == "" && err != nil:
					t.Errorf("CheckSuite = %v, want nil", err)
				case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
					t.Errorf("CheckSuite = %v, want an error naming %q", err, want)
				}
			}
		})
	}
}

// TestCheckSuiteNoRule fails closed on a nil rule.
func TestCheckSuiteNoRule(t *testing.T) {
	t.Parallel()
	if err := CheckSuite(fstest.MapFS{}, nil); err == nil {
		t.Error("CheckSuite(nil rule) = nil")
	}
}
