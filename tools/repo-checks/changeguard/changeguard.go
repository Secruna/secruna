// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package changeguard

import (
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Labels that the owner applies after reading a change (sdl.md §3.5).
const (
	LabelSize        = "large-change-reviewed"
	LabelGovernance  = "governance-change"
	LabelTestRemoval = "test-removal-reviewed"
	LabelGate        = "gate-change-reviewed"
	LabelGolden      = "golden-update-reviewed"
	LabelDependency  = "dependency-change"
	LabelAgentConfig = "agent-config-change"
)

// Rule names, printed with every violation.
const (
	RuleSize        = "size"
	RuleGovernance  = "governance paths"
	RuleMixed       = "governance change mixed with other changes"
	RuleTestRemoval = "test removal"
	RuleGate        = "gate weakening"
	RuleGolden      = "golden update"
	RuleDependency  = "dependencies"
	RuleAgentConfig = "agent configuration"
	RuleHidden      = "hidden characters"
	RuleNoPatch     = "not assessed"
)

// Size limits of sdl.md §3.5.
const (
	maxLines = 600
	maxFiles = 40
)

// Labels returns the seven labels of the guarded rules.
func Labels() []string {
	return []string{LabelSize, LabelGovernance, LabelTestRemoval, LabelGate, LabelGolden, LabelDependency, LabelAgentConfig}
}

// File is one entry of GET /repos/{owner}/{repo}/pulls/{n}/files.
type File struct {
	Filename         string `json:"filename"`
	PreviousFilename string `json:"previous_filename"`
	Status           string `json:"status"`
	Additions        int    `json:"additions"`
	Deletions        int    `json:"deletions"`
	Patch            string `json:"patch"`
}

// Violation is one finding. An empty Label means that no label lets the
// change through.
type Violation struct {
	Rule, Label, File, Text string
}

// String renders a violation as one line; the file name is quoted because it
// comes from the change.
func (v Violation) String() string {
	label := "no label: must be fixed"
	if v.Label != "" {
		label = "label " + v.Label
	}

	return fmt.Sprintf("%q: %s: %s (%s)", v.File, v.Rule, v.Text, label)
}

var (
	testFunc     = regexp.MustCompile(`^[-+]\s*func\s+((?:Test|Fuzz|Benchmark|Example)\w*)\s*\(`)
	skipCall     = regexp.MustCompile(`\.Skip(Now|f)?\(`)
	weakened     = regexp.MustCompile(`//\s*nolint|continue-on-error|\|\|\s*true\b|^\s*-?\s*if:\s*(false|\$\{\{\s*false\s*\}\})\s*$`)
	threshold    = regexp.MustCompile(`(?i)^\s*(?:const\s+)?(\w*(?:max|min|limit|threshold|timeout|budget|depth|size)\w*)\b[^=:]*(?::=|=|:)\s*(\S+)`)
	pinnedAction = regexp.MustCompile(`uses:\s*\S+@[0-9a-f]{40}\b`)
	// hidden: bidirectional controls, zero-width characters, tag characters.
	hidden = regexp.MustCompile(`[\x{061C}\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}\x{2066}-\x{2069}\x{FEFF}\x{E0000}-\x{E007F}]`)
)

// statuses are the file statuses the API documents.
func statuses() []string {
	return []string{"added", "removed", "modified", "renamed", "copied", "changed", "unchanged"}
}

// Governance returns the path patterns of a CODEOWNERS file other than "*".
// It accepts only the forms it can match exactly ("/dir/" and "/file"); any
// other pattern is an error, because a pattern that never matches would let a
// governance change through.
func Governance(codeowners string) ([]string, error) {
	var patterns []string

	for _, line := range strings.Split(codeowners, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}

		if len(fields) < 2 {
			return nil, fmt.Errorf("CODEOWNERS: pattern %q has no owner", fields[0])
		}

		if fields[0] == "*" {
			continue
		}

		if !strings.HasPrefix(fields[0], "/") || strings.ContainsAny(fields[0], "*?[\\!") || fields[0] == "/" {
			return nil, fmt.Errorf("CODEOWNERS: pattern %q is not of the form /dir/ or /file", fields[0])
		}

		patterns = append(patterns, fields[0])
	}

	if len(patterns) == 0 {
		return nil, errors.New("CODEOWNERS lists no governance path")
	}

	return patterns, nil
}

// IsGovernance reports whether a repository path is under one of the patterns.
func IsGovernance(patterns []string, name string) bool {
	for _, pattern := range patterns {
		trimmed := strings.TrimPrefix(pattern, "/")
		if name == strings.TrimSuffix(trimmed, "/") || strings.HasPrefix(name, strings.TrimSuffix(trimmed, "/")+"/") {
			return true
		}
	}

	return false
}

// Check returns the violations of a change that its labels do not cover,
// sorted by rule and file.
func Check(governance []string, files []File, labels []string) []Violation {
	var (
		found               []Violation
		lines, counted      int
		governed, otherwise bool
	)

	add := func(rule, label, file, text string) {
		found = append(found, Violation{Rule: rule, Label: label, File: file, Text: text})
	}

	for _, f := range files {
		if !excluded(f.Filename) {
			lines += f.Additions + f.Deletions
			counted++
		}

		if IsGovernance(governance, f.Filename) || (f.PreviousFilename != "" && IsGovernance(governance, f.PreviousFilename)) {
			governed = true

			add(RuleGovernance, LabelGovernance, f.Filename, "a code-owner path other than * is touched")
		} else {
			otherwise = true
		}

		checkFile(f, add)
	}

	if governed && otherwise {
		add(RuleMixed, "", "*", "a governance change carries no other change; split the pull request")
	}

	if lines > maxLines || counted > maxFiles {
		add(RuleSize, LabelSize, "*", fmt.Sprintf("%d changed lines in %d files outside testdata, generated and lock files; the limits are %d and %d", lines, counted, maxLines, maxFiles))
	}

	var unmet []Violation

	for _, v := range found {
		if v.Label == "" || !slices.Contains(labels, v.Label) {
			unmet = append(unmet, v)
		}
	}

	slices.SortStableFunc(unmet, func(a, b Violation) int {
		return strings.Compare(a.Rule+"\x00"+a.File, b.Rule+"\x00"+b.File)
	})

	return unmet
}

func checkFile(f File, add func(rule, label, file, text string)) {
	name, base := f.Filename, path.Base(f.Filename)

	if !slices.Contains(statuses(), f.Status) || (f.Patch == "" && f.Additions+f.Deletions > 0) {
		add(RuleNoPatch, LabelSize, name, "the change of this file cannot be read from the API (unknown status or no patch); the owner reads it")
	}

	if f.Status == "removed" && isTestOrFixture(name) {
		add(RuleTestRemoval, LabelTestRemoval, name, "a test file or fixture is deleted")
	}

	if f.Status == "renamed" && isTestOrFixture(f.PreviousFilename) && f.PreviousFilename != name {
		add(RuleTestRemoval, LabelTestRemoval, name, "a test file or fixture is renamed from "+fmt.Sprintf("%q", f.PreviousFilename))
	}

	if isGolden(name) {
		add(RuleGolden, LabelGolden, name, "a golden or baseline file changes")
	}

	if base == "go.mod" || base == "go.sum" || base == "pnpm-lock.yaml" {
		add(RuleDependency, LabelDependency, name, "a dependency manifest or lock file changes")
	}

	if isAgentConfig(name) || (f.PreviousFilename != "" && isAgentConfig(f.PreviousFilename)) {
		add(RuleAgentConfig, LabelAgentConfig, name, "a file that configures a coding agent changes")
	}

	checkPatch(f, add)
}

func checkPatch(f File, add func(rule, label, file, text string)) {
	name := f.Filename
	removedFuncs, addedFuncs := map[string]bool{}, map[string]bool{}
	removedLimits, addedLimits := map[string]string{}, map[string]string{}
	allowList := path.Base(name) == ".gitleaksignore" || name == "tools/repo-checks/licences/allowlist.txt"
	yaml := strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml")

	for _, line := range strings.Split(f.Patch, "\n") {
		if line == "" || (line[0] != '+' && line[0] != '-') || strings.HasPrefix(line, "+++") || strings.HasPrefix(line, "---") {
			continue
		}

		added, text := line[0] == '+', line[1:]

		funcs, limits := removedFuncs, removedLimits
		if added {
			funcs, limits = addedFuncs, addedLimits
		}

		if match := testFunc.FindStringSubmatch(line); match != nil && strings.HasSuffix(name, "_test.go") {
			funcs[match[1]] = true
		}

		if match := threshold.FindStringSubmatch(text); match != nil {
			limits[match[1]] = match[2]
		}

		if yaml && pinnedAction.MatchString(text) {
			add(RuleDependency, LabelDependency, name, "a pinned action hash changes")
		}

		switch {
		case !added && name == "testdata/required-tests.yaml":
			add(RuleTestRemoval, LabelTestRemoval, name, "a line of the required-tests manifest is removed")
		case !added:
		case skipCall.MatchString(text):
			add(RuleTestRemoval, LabelTestRemoval, name, "a test is skipped")
			add(RuleGate, LabelGate, name, "a test is skipped")
		case weakened.MatchString(text):
			add(RuleGate, LabelGate, name, "//nolint, continue-on-error, '|| true' or 'if: false' is added")
		case allowList && strings.TrimSpace(text) != "":
			add(RuleGate, LabelGate, name, "an entry is added to an ignore or allow list of a gate")
		}

		if added && hidden.MatchString(text) {
			add(RuleHidden, "", name, "an added line contains a bidirectional control, zero-width or tag character")
		}
	}

	for _, fn := range slices.Sorted(maps.Keys(removedFuncs)) {
		if !addedFuncs[fn] {
			add(RuleTestRemoval, LabelTestRemoval, name, "the test function "+fn+" is removed or renamed")
		}
	}

	for _, limit := range slices.Sorted(maps.Keys(removedLimits)) {
		if value, ok := addedLimits[limit]; ok && value != removedLimits[limit] {
			add(RuleGate, LabelGate, name, "the threshold "+limit+" changes")
		}
	}
}

func segments(name string) []string { return strings.Split(name, "/") }

// excluded reports the files that the size limits do not count: testdata,
// generated files and lock files.
func excluded(name string) bool {
	base := path.Base(name)

	return slices.Contains(segments(name), "testdata") || strings.HasSuffix(name, ".gen.go") ||
		base == "go.sum" || base == "pnpm-lock.yaml"
}

func isTestOrFixture(name string) bool {
	return strings.HasSuffix(name, "_test.go") || slices.Contains(segments(name), "testdata")
}

func isGolden(name string) bool {
	base := path.Base(name)

	return strings.HasSuffix(base, ".golden") || strings.Contains(base, ".golden.") || strings.HasSuffix(base, ".snap") ||
		slices.Contains(segments(name), "golden") || (strings.Contains(base, "baseline") && !strings.HasSuffix(base, ".go"))
}

// isAgentConfig matches the agent configuration of sdl.md §3.5 at any depth
// outside testdata, where it is a scan fixture.
func isAgentConfig(name string) bool {
	parts := segments(name)
	if slices.Contains(parts, "testdata") {
		return false
	}

	for _, part := range parts[:len(parts)-1] {
		if part == ".claude" || part == ".cursor" || part == ".codex" {
			return true
		}
	}

	base := parts[len(parts)-1]

	return base == "AGENTS.md" || base == "CLAUDE.md" || base == ".mcp.json"
}
