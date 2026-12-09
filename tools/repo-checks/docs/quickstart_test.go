// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package docs

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// channel is the functions of the install matrix's quick start that its
// release installer step calls, in order, before it records the time.
func channel() []string { return []string{"install_archive", "check_version", "scan_sample", "finish"} }

// harness matches the matrix commands that only check, record or prepare a
// result for the harness; a person following the README does not run them.
var harness = regexp.MustCompile(`^(local |say |shift$|rm -rf |case |\[ -f |\[ \$code |grep -q SCN-601 |mkdir -p (\$out|\.)$|cd \.$|QS_\w+=)`)

var (
	handler  = regexp.MustCompile(`\s*\|\|\s*(return \d+|\{[^}]*\}|\w+=\$\?)`)
	captured = regexp.MustCompile(`^\w+=\$\((.*)\)$`)
	funcHead = regexp.MustCompile(`^(\w+)\(\) \{$`)
	assign   = regexp.MustCompile(`^(VERSION)=(\S+)$`)
	// installerBase is the release download address that install-ci.sh uses.
	installerBase = regexp.MustCompile(`(?m)^base=(https://\S+)$`)
)

// renames maps the matrix's names to the README's: its local server (the
// release download address of install-ci.sh), its network cut, the binary
// path, its capture of the report, its variables and its scratch directories,
// which the README does not have.
func renames(base string) *strings.Replacer {
	return strings.NewReplacer("offline ", "", `"$@"`, "./.secruna/bin/secruna", "$QS_SAMPLE", ".",
		`"$base/v$QS_VERSION/`, base+"/v${VERSION}/", ` > "$out/report.md"`, "", "$dir/", "", "$out/", "", "$dir", ".")
}

// logical joins continued lines and drops blank lines and comments.
func logical(text string) []string {
	var lines []string

	for _, line := range strings.Split(strings.ReplaceAll(text, "\\\n", " "), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			lines = append(lines, line)
		}
	}

	return lines
}

// functions returns the bodies of the multi-line shell functions of a block.
func functions(block string) map[string][]string {
	bodies := map[string][]string{}
	lines := logical(block)

	for i, line := range lines {
		head := funcHead.FindStringSubmatch(strings.TrimSpace(line))
		if head == nil {
			continue
		}

		indent := len(line) - len(strings.TrimLeft(line, " "))
		for j := i + 1; j < len(lines); j++ {
			if strings.TrimSpace(lines[j]) == "}" && len(lines[j])-len(strings.TrimLeft(lines[j], " ")) == indent {
				bodies[head[1]] = lines[i+1 : j]

				break
			}
		}
	}

	return bodies
}

// commands normalises shell lines to the commands they run: error handlers
// dropped, names renamed, double quotes removed, a for loop kept whole, other
// lines split at "; " and " && ". Of "if … else … fi" it keeps the else
// branch. A call of a function in funcs is replaced by the function's
// commands.
func commands(lines []string, funcs map[string][]string, fromMatrix bool, base string) []string {
	var out []string

	skip := false

	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(handler.ReplaceAllString(lines[i], ""))

		switch {
		case fromMatrix && strings.HasPrefix(line, "if ") && strings.HasSuffix(line, "; then"):
			skip = true

			continue
		case fromMatrix && (line == "else" || line == "fi"):
			skip = false

			continue
		case skip:
			continue
		case strings.HasPrefix(line, "for ") && strings.HasSuffix(line, "; do"):
			for i++; i < len(lines) && strings.TrimSpace(lines[i]) != "done"; i++ {
				line += " " + strings.TrimSpace(handler.ReplaceAllString(lines[i], "")) + ";"
			}

			line += " done"
		}

		line = strings.ReplaceAll(renames(base).Replace(line), `"`, "")
		parts := []string{line}

		if !strings.HasPrefix(line, "for ") && !strings.HasPrefix(line, "case ") {
			if strings.HasPrefix(line, "(") {
				line = strings.TrimSuffix(strings.TrimPrefix(line, "("), ")")
			}

			parts = strings.FieldsFunc(strings.ReplaceAll(line, " && ", "; "), func(r rune) bool { return r == ';' })
		}

		for _, part := range parts {
			part = strings.Join(strings.Fields(part), " ")
			if m := captured.FindStringSubmatch(part); m != nil {
				part = m[1]
			}

			if body, ok := funcs[strings.SplitN(part, " ", 2)[0]]; ok {
				out = append(out, commands(body, funcs, fromMatrix, base)...)
			} else if part != "" && (!fromMatrix || !harness.MatchString(part)) {
				out = append(out, part)
			}
		}
	}

	return out
}

// quickStartProblems compares the README quick start with the release
// installer channel of the install matrix, command by command and in order,
// checks that the README downloads install-ci.sh from the address install-ci.sh
// itself downloads from (template), and checks the README's VERSION against the
// matrix.
func quickStartProblems(readme, workflow, template string) []string {
	var problems []string

	fail := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	block, err := Between(readme, "<!-- quick-start:begin -->", "<!-- quick-start:end -->")
	if err != nil {
		return []string{"README.md has no quick start"}
	}

	qs, err := Between(workflow, "# QS-BEGIN", "# QS-END")
	if err != nil {
		return []string{"the install matrix has no QS block"}
	}

	step, err := Between(workflow, `- name: "Quick start: release installer`, "- name:")
	if err != nil {
		return []string{"the install matrix has no release installer step"}
	}

	base := installerBase.FindStringSubmatch(template)
	if base == nil {
		return []string{"install-ci.sh.tmpl has no release download address (base=https://...)"}
	}

	funcs := functions(qs)

	var calls []string

	for _, line := range logical(step) {
		if name := strings.Fields(line)[0]; funcs[name] != nil {
			calls = append(calls, name)
		}
	}

	if !slices.Equal(calls, channel()) {
		fail("the release installer step calls %v, want %v", calls, channel())
	}

	var want []string
	for _, name := range channel()[:3] {
		want = append(want, commands(funcs[name], funcs, true, base[1])...)
	}

	lines := logical(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(block), "```sh"), "```"))
	vars := map[string]string{}

	for len(lines) > 0 && assign.MatchString(strings.TrimSpace(lines[0])) {
		m := assign.FindStringSubmatch(strings.TrimSpace(lines[0]))
		vars[m[1]], lines = m[2], lines[1:]
	}

	if diff := cmp.Diff(want, commands(lines, nil, false, base[1])); diff != "" {
		fail("README quick start differs from the install matrix (-matrix +README):\n%s", diff)
	}

	release := regexp.MustCompile(`grep -Eq '(\^v[^']+)'`).FindStringSubmatch(workflow)
	if release == nil || !regexp.MustCompile(release[1]).MatchString("v"+vars["VERSION"]) {
		fail("VERSION=%q is not a release version of the install matrix", vars["VERSION"])
	}

	return problems
}

// TestQuickStartMatchesInstallMatrix checks that the README quick start is the
// exact command sequence of the install matrix's release installer channel
// (NFR-1.6).
func TestQuickStartMatchesInstallMatrix(t *testing.T) {
	for _, problem := range quickStartProblems(read(t, "README.md"), read(t, ".github/workflows/install-matrix.yml"), read(t, installerTemplate)) {
		t.Error(problem)
	}
}

// installerTemplate is the source of the release asset install-ci.sh.
const installerTemplate = "integrations/ci/install-ci.sh.tmpl"

// TestQuickStartComparisonFails proves that a changed order, argument, path,
// download address, version or a missing step in either file is found.
func TestQuickStartComparisonFails(t *testing.T) {
	readme, workflow, template := read(t, "README.md"), read(t, ".github/workflows/install-matrix.yml"), read(t, installerTemplate)
	version, scan := "./.secruna/bin/secruna version\n", "./.secruna/bin/secruna scan .\n"

	if problems := quickStartProblems(readme, workflow, template); len(problems) > 0 {
		t.Fatalf("the unchanged files must match before a mutation can count: %v", problems)
	}

	for name, files := range map[string][3]string{
		"README order":            {strings.Replace(strings.Replace(readme, version, "", 1), scan, scan+version, 1), workflow, template},
		"README install dir":      {strings.Replace(readme, "./.secruna/bin/secruna scan", "./bin/secruna scan", 1), workflow, template},
		"README scanned path":     {strings.Replace(readme, scan, "./.secruna/bin/secruna scan src\n", 1), workflow, template},
		"README download address": {strings.Replace(readme, "curl -fsSLO https://github.com/", "curl -fsSLO https://example.com/", 1), workflow, template},
		"README missing step":     {strings.Replace(readme, "sh install-ci.sh\n", "", 1), workflow, template},
		"README version":          {strings.Replace(readme, "VERSION=0.", "VERSION=latest-0.", 1), workflow, template},
		"matrix new step":         {readme, strings.Replace(workflow, "      (cd \"$dir\" && sh install-ci.sh) ||", "      chmod 700 \"$dir/install-ci.sh\"\n            (cd \"$dir\" && sh install-ci.sh) ||", 1), template},
		"matrix flag":             {readme, strings.Replace(workflow, `scan "$QS_SAMPLE"`, `scan --quiet "$QS_SAMPLE"`, 1), template},
		"matrix channel":          {readme, strings.Replace(workflow, "          check_version offline \"${QS_BARE[@]}\" \"$QS_BIN\"\n          t1=", "          t1=", 1), template},
		"installer address":       {readme, workflow, strings.Replace(template, "base=https://github.com/", "base=https://example.com/", 1)},
	} {
		if files[0] == readme && files[1] == workflow && files[2] == template {
			t.Errorf("%s: the mutation did not apply", name)
		} else if len(quickStartProblems(files[0], files[1], files[2])) == 0 {
			t.Errorf("%s: no problem found, want one", name)
		}
	}
}
