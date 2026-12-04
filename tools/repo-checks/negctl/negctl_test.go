// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package negctl_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/negctl"
)

func TestParse(t *testing.T) {
	t.Parallel()

	got, err := negctl.Parse("# comment\n\nsabotage_x  .  ./pkg/a  TestOne,TestTwo\n")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if len(got) != 1 || got[0].Tag != "sabotage_x" || got[0].Dir != "." || got[0].Package != "./pkg/a" ||
		!slices.Equal(got[0].Tests, []string{"TestOne", "TestTwo"}) {
		t.Fatalf("Parse = %+v", got)
	}

	for _, bad := range []string{"sabotage_x . ./pkg/a", "tag_x . ./pkg/a TestOne", "sabotage_x . ./pkg/a TestOne extra"} {
		if _, err := negctl.Parse(bad); err == nil {
			t.Errorf("Parse(%q) succeeded, want an error", bad)
		}
	}
}

const testOutput = `{"Action":"start","Package":"example.test/a"}
{"Action":"run","Test":"TestCaught"}
{"Action":"output","Test":"TestCaught","Output":"--- FAIL\n"}
{"Action":"fail","Test":"TestCaught"}
{"Action":"run","Test":"TestBlind"}
{"Action":"pass","Test":"TestBlind"}
{"Action":"skip","Test":"TestSkipped"}
{"Action":"fail","Test":"TestParent/sub"}
# example.test/a [build output that is not JSON]
{"Action":"fail","Package":"example.test/a"}
`

func TestOutcomesKeepsTopLevelTestResultsOnly(t *testing.T) {
	t.Parallel()

	got, err := negctl.Outcomes(strings.NewReader(testOutput))
	if err != nil {
		t.Fatalf("Outcomes: %v", err)
	}

	want := map[string]string{"TestCaught": "fail", "TestBlind": "pass", "TestSkipped": "skip"}
	if len(got) != len(want) {
		t.Fatalf("Outcomes = %v, want %v", got, want)
	}

	for test, outcome := range want {
		if got[test] != outcome {
			t.Errorf("Outcomes[%s] = %q, want %q", test, got[test], outcome)
		}
	}
}

// A passing test, a skipped test, a test that did not run and a build that
// did not compile (no test events at all) are all "not detected".
func TestUndetected(t *testing.T) {
	t.Parallel()

	outcomes, err := negctl.Outcomes(strings.NewReader(testOutput))
	if err != nil {
		t.Fatalf("Outcomes: %v", err)
	}

	control := negctl.Control{Tests: []string{"TestCaught", "TestBlind", "TestSkipped", "TestAbsent"}}

	got := negctl.Undetected(control, outcomes)
	want := []string{"TestAbsent did not run", "TestBlind ended with pass", "TestSkipped ended with skip"}

	if !slices.Equal(got, want) {
		t.Fatalf("Undetected = %q, want %q", got, want)
	}

	if got := negctl.Undetected(negctl.Control{Tests: []string{"TestCaught"}}, outcomes); len(got) != 0 {
		t.Fatalf("Undetected = %q, want none", got)
	}

	if got := negctl.Undetected(negctl.Control{Tests: []string{"TestCaught"}}, map[string]string{}); len(got) != 1 {
		t.Fatalf("a build without test events must count as not detected, got %q", got)
	}
}
