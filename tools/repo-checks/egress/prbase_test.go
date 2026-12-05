// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/versions"
)

func TestExecutionTrace(t *testing.T) {
	const launch = `12 execve("/bin/secruna", ["/bin/secruna", "scan"], 0x123 /* 3 vars */) = 0` + "\n"
	const end = "12 +++ exited with 0 +++\n"
	const client = `13 execve("/usr/bin/claude", ["claude", "--version"], 0x123 /* 3 vars */) = 0` + "\n13 +++ exited with 0 +++\n"
	clients := []string{"claude", "codex"}
	for _, tc := range []struct {
		name, trace string
		programs    []string
		valid       bool
	}{
		{"scanner only", launch + end, nil, true},
		{"thread exit", launch + "13 +++ exited with 0 +++\n" + end, nil, true},
		{"child", launch + `13 execve("/bin/other", ["other"], 0x123) = 0` + "\n" + end, nil, false},
		{"failed attempt", launch + `13 execve("/missing", [], 0x123) = -1 ENOENT` + "\n" + end, nil, false},
		{"execveat", launch + `13 execveat(3, "", [], 0x123, AT_EMPTY_PATH) = 0` + "\n" + end, nil, false},
		{"unfinished", launch + `13 execve("/bin/other", [], 0x123 <unfinished ...>` + "\n" + end, nil, false},
		{"missing launch", end, nil, false},
		{"missing exit", launch, nil, false},
		{"wrong exit", launch + "13 +++ exited with 0 +++\n", nil, false},
		{"wrong program", strings.Replace(launch, "/bin/secruna", "/bin/other", 1) + end, nil, false},
		{"malformed launch", "12 execve(bad) = 0\n" + end, nil, false},
		{"empty", "", nil, false},
		{"bomb", strings.Repeat("x", inputLimit+1), nil, false},
		{"client without allowance", launch + client + end, nil, false},
		{"documented client", launch + client + end, clients, true},
		{"documented client failed", launch + `13 execve("/usr/bin/codex", ["/usr/bin/codex", "--version"], 0x1) = -1 EACCES (Permission denied)` + "\n" + end, clients, true},
		{"documented client resumed", launch + `13 execve("/usr/bin/claude", ["claude", "--version"], 0x1 <unfinished ...>` + "\n12 --- SIGURG {si_signo=SIGURG} ---\n13 <... execve resumed>) = 0\n" + end, clients, true},
		{"undocumented program", launch + `13 execve("/bin/sh", ["sh", "--version"], 0x1) = 0` + "\n" + end, clients, false},
		{"client prefix", launch + `13 execve("/usr/bin/claude-evil", ["claude", "--version"], 0x1) = 0` + "\n" + end, clients, false},
		{"client other arguments", launch + `13 execve("/usr/bin/claude", ["claude", "-p", "x"], 0x1) = 0` + "\n" + end, clients, false},
		{"client execveat", launch + `13 execveat(3, "claude", ["claude", "--version"], 0x1, 0) = 0` + "\n" + end, clients, false},
		{"orphan resume", launch + "13 <... execve resumed>) = 0\n" + end, clients, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			network, err := checkExecutions(tc.trace, "/bin/secruna", tc.programs)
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

// Only --detect-versions runs programs by design, and only the documented
// clients; every other scan case keeps the zero-execution rule.
func TestDetectVersionsExecutionAllowance(t *testing.T) {
	runs, err := cases("scan")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, p := range versions.Programs() {
		want = append(want, p.Name)
	}
	seen := false
	for _, run := range runs {
		detect := slices.Contains(run.args, "--detect-versions")
		seen = seen || detect
		if detect != (len(run.programs) > 0) || (detect && !slices.Equal(run.programs, want)) {
			t.Errorf("%v: programs %v", run.args, run.programs)
		}
		if note := executionNote(run); detect == (note == "0 subsequent program executions") {
			t.Errorf("%v: note %q", run.args, note)
		}
	}
	if !seen {
		t.Fatal("no --detect-versions case")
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
