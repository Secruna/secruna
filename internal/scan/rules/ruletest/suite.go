// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"

	"github.com/secruna/secruna/internal/scan/rules"
)

// The kinds of tests[].kind and the minimum count of each (NFR-1.2).
const (
	KindTruePositive = "true_positive"
	KindTrueNegative = "true_negative"
	MinCases         = 3
)

var errNoRule = errors.New("ruletest: no rule")

// CheckSuite checks the tests[] of r against the directories
// <r.ID>.tests/<case>/ of fsys (the rules directory): every listed case has
// a directory, every directory is listed, a case is listed once with a
// known kind, and there are at least MinCases true_positive and MinCases
// true_negative cases. The error names every case at fault.
func CheckSuite(fsys fs.FS, r *rules.Rule) error {
	if r == nil {
		return errNoRule
	}
	dir := r.ID + ".tests"
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("ruletest: %s: list %s: %w", r.ID, dir, err)
	}
	var errs []error
	var dirs []string
	for _, e := range entries {
		if !e.IsDir() {
			errs = append(errs, fmt.Errorf("%s/%s is not a case directory", dir, e.Name()))
			continue
		}
		dirs = append(dirs, e.Name())
	}
	count := map[string]int{}
	var listed []string
	for _, tc := range r.Tests {
		switch {
		case slices.Contains(listed, tc.Case):
			errs = append(errs, fmt.Errorf("case %s is listed twice", tc.Case))
			continue
		case tc.Kind != KindTruePositive && tc.Kind != KindTrueNegative:
			errs = append(errs, fmt.Errorf("case %s has unknown kind %q", tc.Case, tc.Kind))
		}
		listed = append(listed, tc.Case)
		count[tc.Kind]++
		if !slices.Contains(dirs, tc.Case) {
			errs = append(errs, fmt.Errorf("case %s is listed in tests[] but has no directory %s/%s", tc.Case, dir, tc.Case))
		}
	}
	for _, d := range dirs {
		if !slices.Contains(listed, d) {
			errs = append(errs, fmt.Errorf("directory %s/%s is not listed in tests[]", dir, d))
		}
	}
	for _, kind := range []string{KindTruePositive, KindTrueNegative} {
		if count[kind] < MinCases {
			errs = append(errs, fmt.Errorf("needs at least %d %s cases, has %d", MinCases, kind, count[kind]))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("ruletest: %s: %w", r.ID, err)
	}
	return nil
}
