// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"io"
	"math/rand/v2"
	"slices"
	"testing"
)

// TestScanFlagsProperty gives 20000 argument lists, drawn with a fixed seed
// from flags, values and malformed values, to the flag parser and the flag
// checks of secruna scan, without a scan: neither panics, a refusal of the
// checks is a usage error (exit 2), and what they accept has a known scope,
// depth and --fail-on level, so that a mistyped level never turns the gate off.
func TestScanFlagsProperty(t *testing.T) {
	t.Parallel()

	flags := []string{
		"--fail-on", "--scope", "--max-depth", "--min-severity", "--output", "--format", "--today", "--unit-label",
		"--report", "--config-changed", "--sarif-category", "--no-such-flag", "--", "-",
	}
	values := []string{
		"none", "high", "NONE", " none", "none\x00", "repo", "all", "user", "0", "10", "11", "-1", "99999999999999999999",
		"json", "json=out.json", "sarif", "sarif=", "=", "", "2026-12-01", "2026-13-01", "ci", "a/b", "../x", "\xff", "assessment", "low",
	}
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: reproducible test input, not a secret.
	accepted, refused := 0, 0

	for range 20000 {
		var args []string
		for range 1 + rng.IntN(3) {
			flag, value := flags[rng.IntN(len(flags))], values[rng.IntN(len(values))]
			if rng.IntN(2) == 0 {
				args = append(args, flag+"="+value)
			} else {
				args = append(args, flag, value)
			}
		}

		sf, err := parsedScanFlags(t, args)
		if err != nil {
			refused++
			continue // refused by the parser: cobra never runs the command
		}
		if err := checkScanFlags(&sf); err != nil {
			refused++
			if !errors.Is(err, errUsage) {
				t.Fatalf("%q: the refusal is not a usage error: %v", args, err)
			}
			continue
		}

		accepted++
		if !slices.Contains([]string{"critical", "high", "medium", "low", "none"}, sf.failOn) ||
			!slices.Contains([]string{"repo", "user", "all"}, sf.scope) || sf.maxDepth < 0 || sf.maxDepth > maxDepthLimit {
			t.Fatalf("%q: accepted --fail-on %q --scope %q --max-depth %d", args, sf.failOn, sf.scope, sf.maxDepth)
		}
	}

	if accepted == 0 || refused == 0 {
		t.Fatalf("accepted %d, refused %d argument lists; want some of each", accepted, refused)
	}
}

// parsedScanFlags parses args with the flags of the scan command and returns
// the values that checkScanFlags reads, or the error of the parser.
func parsedScanFlags(t *testing.T, args []string) (scanFlags, error) {
	t.Helper()

	var code int

	cmd := newScan(t.Context(), io.Discard, io.Discard, Build{}, &code)
	if err := cmd.ParseFlags(args); err != nil {
		return scanFlags{}, err //nolint:wrapcheck // the test only looks at its presence
	}

	fl := cmd.Flags()
	value := func(name string) string { return fl.Lookup(name).Value.String() }
	depth, err1 := fl.GetInt("max-depth")
	outputs, err2 := fl.GetStringArray("output")
	changed, err3 := fl.GetStringArray("config-changed")
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Fatal(err)
	}

	return scanFlags{
		scope: value("scope"), maxDepth: depth, failOn: value("fail-on"), minSeverity: value("min-severity"),
		outputArgs: outputs, format: value("format"), today: value("today"), unitLabel: value("unit-label"),
		report: value("report"), configChanged: changed,
		sarif: sarifFlags{category: value("sarif-category"), categorySet: fl.Changed("sarif-category"), set: fl.Changed("sarif-category")},
	}, nil
}
