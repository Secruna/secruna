// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package versions

import (
	"bytes"
	"regexp"
	"strings"
)

// maxVersion is the longest version string kept.
const maxVersion = 64

// versionRE is a dotted version with an optional pre-release or build
// suffix, e.g. 2.0.14, 0.46.0, 2025.09.18-7ae6800.
var versionRE = regexp.MustCompile(`^v?([0-9]+(?:\.[0-9]+)+(?:[-+][0-9A-Za-z.-]+)?)$`)

// Parse returns the version in the --version output of program, read from
// its first line only: "2.0.14 (Claude Code)" for claude, "codex-cli
// 0.46.0" for codex, the bare version for the others. Output of any other
// form leaves the version unknown (false).
func Parse(program string, out []byte) (string, bool) {
	line, _, _ := bytes.Cut(out, []byte("\n"))
	s := strings.TrimSuffix(string(line), "\r")

	switch program {
	case "claude":
		s = strings.TrimSuffix(s, " (Claude Code)")
	case "codex":
		s = strings.TrimPrefix(s, "codex-cli ")
	case "cursor", "cursor-agent", "copilot", "code":
	default:
		return "", false
	}

	m := versionRE.FindStringSubmatch(s)
	if m == nil || len(m[1]) > maxVersion {
		return "", false
	}

	return m[1], true
}
