// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package vulns_test

import (
	"slices"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/vulns"
)

func report(groups string) []byte {
	return []byte(`{"results":[{"source":{"path":"/x/web/pnpm-lock.yaml","type":"lockfile"},"packages":[
		{"package":{"name":"globlib","version":"1.2.3","ecosystem":"npm"},"groups":[` + groups + `]}]}]}`)
}

func TestEvaluateSplitsFindingsAtTheHighThreshold(t *testing.T) {
	t.Parallel()

	findings, err := vulns.Evaluate(report(
		`{"ids":["GHSA-low"],"max_severity":"3.1"},` +
			`{"ids":["GHSA-medium"],"max_severity":"6.9"},` +
			`{"ids":["GHSA-high","CVE-1"],"max_severity":"7.0"},` +
			`{"ids":["GHSA-critical"],"max_severity":"9.8"}`))
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}

	var blocking, reported []string

	for _, finding := range findings {
		if finding.Package != "globlib@1.2.3" {
			t.Errorf("Package = %q, want globlib@1.2.3", finding.Package)
		}

		if finding.Blocking {
			blocking = append(blocking, finding.ID)
		} else {
			reported = append(reported, finding.ID)
		}
	}

	if want := []string{"GHSA-critical", "GHSA-high"}; !slices.Equal(blocking, want) {
		t.Errorf("blocking = %q, want %q", blocking, want)
	}

	if want := []string{"GHSA-low", "GHSA-medium"}; !slices.Equal(reported, want) {
		t.Errorf("reported = %q, want %q", reported, want)
	}
}

// A severity that is absent or cannot be read must block: unknown is not low.
func TestEvaluateBlocksWhenTheSeverityIsUnknown(t *testing.T) {
	t.Parallel()

	for name, group := range map[string]string{
		"empty":        `{"ids":["GHSA-a"],"max_severity":""}`,
		"absent":       `{"ids":["GHSA-a"]}`,
		"not a number": `{"ids":["GHSA-a"],"max_severity":"MODERATE"}`,
		"negative":     `{"ids":["GHSA-a"],"max_severity":"-1"}`,
		"above ten":    `{"ids":["GHSA-a"],"max_severity":"42"}`,
		"not finite":   `{"ids":["GHSA-a"],"max_severity":"NaN"}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			findings, err := vulns.Evaluate(report(group))
			if err != nil {
				t.Fatalf("Evaluate: %v", err)
			}

			if len(findings) != 1 || !findings[0].Blocking {
				t.Fatalf("findings = %+v, want one blocking finding", findings)
			}
		})
	}
}

func TestEvaluateAcceptsACleanReport(t *testing.T) {
	t.Parallel()

	findings, err := vulns.Evaluate([]byte(`{"results":[]}`))
	if err != nil || len(findings) != 0 {
		t.Fatalf("Evaluate = %v, %v; want no finding and no error", findings, err)
	}
}

// A report without the "results" member is not a clean report: the scanner
// did not produce one.
func TestEvaluateRejectsWhatIsNotAReport(t *testing.T) {
	t.Parallel()

	for name, content := range map[string]string{
		"empty":           ``,
		"not JSON":        `no package sources found`,
		"no results":      `{}`,
		"results is null": `{"results":null}`,
		"group, no id":    `{"results":[{"packages":[{"package":{"name":"a","version":"1"},"groups":[{"ids":[],"max_severity":"9"}]}]}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := vulns.Evaluate([]byte(content)); err == nil {
				t.Fatal("Evaluate accepted input that is not a usable report")
			}
		})
	}
}
