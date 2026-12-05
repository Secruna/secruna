// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// checkExecutions removes exactly the initial scanner launch from the
// network trace. Every later execution attempt, successful or not, fails,
// except an execve of one of programs (by base name) with the single argument
// --version; those lines are removed too. Children stay traced for network.
func checkExecutions(trace, binary string, programs []string) (string, error) {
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
	pending := map[string]bool{}
	network := make([]string, 0, len(lines))
	for _, line := range lines[1:] {
		if strings.Contains(line, "execve(") || strings.Contains(line, "execveat(") || strings.Contains(line, "execve resumed>") || strings.Contains(line, "execveat resumed>") {
			if !allowedExecution(line, programs, pending) {
				return "", fmt.Errorf("subsequent program execution attempt")
			}
			continue
		}
		network = append(network, line)
		if m := exit.FindStringSubmatch(strings.TrimSpace(line)); m != nil && m[1] == first[1] {
			ended = true
		}
	}
	if !ended || len(pending) != 0 {
		return "", fmt.Errorf("incomplete scanner execution trace")
	}
	return strings.Join(network, "\n"), nil
}

var (
	clientExec   = regexp.MustCompile(`^([0-9]+)\s+execve\("((?:[^"\\]|\\.)*)", \["(?:[^"\\]|\\.)*", "--version"\], .*(\) = (?:0|-1 [A-Z]+.*)|<unfinished \.\.\.>)$`)
	clientResume = regexp.MustCompile(`^([0-9]+)\s+<\.\.\. execve resumed>\) = (?:0|-1 [A-Z]+.*)$`)
)

// allowedExecution reports whether line is a documented client's version
// probe. An unfinished probe must resume in the same process.
func allowedExecution(line string, programs []string, pending map[string]bool) bool {
	if len(programs) == 0 {
		return false
	}
	if m := clientResume.FindStringSubmatch(line); m != nil && pending[m[1]] {
		delete(pending, m[1])
		return true
	}
	m := clientExec.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	program, err := strconv.Unquote(`"` + m[2] + `"`)
	if err != nil || !slices.Contains(programs, path.Base(program)) {
		return false
	}
	if strings.HasSuffix(m[3], "<unfinished ...>") {
		pending[m[1]] = true
	}
	return true
}
