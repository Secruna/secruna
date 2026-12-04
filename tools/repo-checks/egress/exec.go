// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// checkExecutions removes exactly the initial scanner launch from the
// network trace. Every later execution attempt, successful or not, fails.
func checkExecutions(trace, binary string) (string, error) {
	if len(trace) > inputLimit {
		return "", fmt.Errorf("trace limit")
	}
	launch := regexp.MustCompile(`^([0-9]+)\s+execve\(("(?:[^"\\]|\\.)*"), \[.*\], .*\) = 0$`)
	exit := regexp.MustCompile(`^([0-9]+)\s+\+\+\+ exited with [0-9]{1,3} \+\+\+$`)
	lines := strings.Split(strings.TrimSpace(trace), "\n")
	first := launch.FindStringSubmatch(lines[0])
	if first == nil {
		return "", fmt.Errorf("missing or malformed scanner execution trace")
	}
	program, err := strconv.Unquote(first[2])
	if err != nil || program != binary {
		return "", fmt.Errorf("initial execution is not the scanner")
	}
	ended := false
	for _, line := range lines[1:] {
		if strings.Contains(line, "execve(") || strings.Contains(line, "execveat(") || strings.Contains(line, "execve resumed>") || strings.Contains(line, "execveat resumed>") {
			return "", fmt.Errorf("subsequent program execution attempt")
		}
		if m := exit.FindStringSubmatch(strings.TrimSpace(line)); m != nil && m[1] == first[1] {
			ended = true
		}
	}
	if !ended {
		return "", fmt.Errorf("incomplete scanner execution trace")
	}
	return strings.Join(lines[1:], "\n"), nil
}
