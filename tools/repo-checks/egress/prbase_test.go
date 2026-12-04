// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"strings"
	"testing"
)

func TestExecutionTrace(t *testing.T) {
	const launch = `12 execve("/bin/secruna", ["/bin/secruna", "scan"], 0x123 /* 3 vars */) = 0` + "\n"
	const end = "12 +++ exited with 0 +++\n"
	for _, tc := range []struct {
		name, trace string
		valid       bool
	}{
		{"scanner only", launch + end, true},
		{"thread exit", launch + "13 +++ exited with 0 +++\n" + end, true},
		{"child", launch + `13 execve("/bin/other", ["other"], 0x123) = 0` + "\n" + end, false},
		{"failed attempt", launch + `13 execve("/missing", [], 0x123) = -1 ENOENT` + "\n" + end, false},
		{"execveat", launch + `13 execveat(3, "", [], 0x123, AT_EMPTY_PATH) = 0` + "\n" + end, false},
		{"unfinished", launch + `13 execve("/bin/other", [], 0x123 <unfinished ...>` + "\n" + end, false},
		{"missing launch", end, false},
		{"missing exit", launch, false},
		{"wrong exit", launch + "13 +++ exited with 0 +++\n", false},
		{"wrong program", strings.Replace(launch, "/bin/secruna", "/bin/other", 1) + end, false},
		{"malformed launch", "12 execve(bad) = 0\n" + end, false},
		{"empty", "", false},
		{"bomb", strings.Repeat("x", inputLimit+1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			network, err := checkExecutions(tc.trace, "/bin/secruna")
			if (err == nil) != tc.valid {
				t.Fatalf("valid %v, error %v", tc.valid, err)
			}
			if tc.valid {
				if err := checkTrace(network, ""); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestPRBaseCaseRegistered(t *testing.T) {
	runs, err := cases("scan")
	if err != nil {
		t.Fatal(err)
	}
	for _, run := range runs {
		if strings.Contains(strings.Join(run.args, " "), "--pr-base-dir") {
			return
		}
	}
	t.Fatal("no pr-base invocation")
}
