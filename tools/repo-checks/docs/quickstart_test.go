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
// release archive step calls, in order, before it records the time.
func channel() []string { return []string{"install_archive", "check_version", "scan_sample", "finish"} }

// harness matches the matrix commands that only check, record or prepare a
// result for the harness; a person following the README does not run them.
var harness = regexp.MustCompile(`^(local |say |shift$|rm -rf |case |\[ -f |\[ \$code |grep -q SCN-601 |mkdir -p \$out$|cd \.$|QS_\w+=)`)

var (
	handler  = regexp.MustCompile(`\s*\|\|\s*(return \d+|\{[^}]*\}|\w+=\$\?)`)
	captured = regexp.MustCompile(`^\w+=\$\((.*)\)$`)
	funcHead = regexp.MustCompile(`^(\w+)\(\) \{$`)
	assign   = regexp.MustCompile(`^(VERSION|ARCHIVE|BASE)=(\S+)$`)
)

// renames maps the matrix's names to the README's: its pinned cosign, its
// network cut, its binary path, its checksum helper (sha256sum on Linux), its
// variables and its scratch directories, which the README does not have.
func renames() *strings.Replacer {
	return strings.NewReplacer(`"$QS_COSIGN"`, "cosign", "offline ", "", `"$@"`, "./bin/secruna",
		"sha256_check ", "sha256sum -c ", "$QS_ARCHIVE", "$ARCHIVE", "$QS_SAMPLE", ".", "$base", "$BASE",
		"$dir/", "", "$1/", "", "$out/", "", "$dir", ".")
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
// branch: the release signature rather than the snapshot key, tar rather than
// zip. A call of a function in funcs is replaced by the function's commands.
func commands(lines []string, funcs map[string][]string, fromMatrix bool) []string {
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

		line = strings.ReplaceAll(renames().Replace(line), `"`, "")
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
				out = append(out, commands(body, funcs, fromMatrix)...)
			} else if part != "" && (!fromMatrix || !harness.MatchString(part)) {
				out = append(out, part)
			}
		}
	}

	return out
}

// quickStartProblems compares the README quick start with the release archive
// channel of the install matrix on Linux amd64, command by command and in
// order, and checks the README's three assignments against the matrix.
func quickStartProblems(readme, workflow string) []string {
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

	step, err := Between(workflow, `- name: "Quick start: release archive`, "- name:")
	if err != nil {
		return []string{"the install matrix has no release archive step"}
	}

	funcs := functions(qs)

	var calls []string

	for _, line := range logical(step) {
		if name := strings.Fields(line)[0]; funcs[name] != nil {
			calls = append(calls, name)
		}
	}

	if !slices.Equal(calls, channel()) {
		fail("the release archive step calls %v, want %v", calls, channel())
	}

	var want []string
	for _, name := range channel()[:3] {
		want = append(want, commands(funcs[name], funcs, true)...)
	}

	lines := logical(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(block), "```sh"), "```"))
	vars := map[string]string{}

	for len(lines) > 0 && assign.MatchString(strings.TrimSpace(lines[0])) {
		m := assign.FindStringSubmatch(strings.TrimSpace(lines[0]))
		vars[m[1]], lines = m[2], lines[1:]
	}

	if diff := cmp.Diff(want, commands(lines, nil, false)); diff != "" {
		fail("README quick start differs from the install matrix (-matrix +README):\n%s", diff)
	}

	release := regexp.MustCompile(`grep -Eq '(\^v[^']+)'`).FindStringSubmatch(workflow)
	if release == nil || !regexp.MustCompile(release[1]).MatchString("v"+vars["VERSION"]) {
		fail("VERSION=%q is not a release version of the install matrix", vars["VERSION"])
	}

	archive := regexp.MustCompile(`QS_ARCHIVE=(secruna_[^"]+)"`).FindStringSubmatch(workflow)
	linux := strings.NewReplacer("${version}", "${VERSION}", "${QS_GOOS}", "linux", "${QS_GOARCH}", "amd64", "$QS_EXT", "tar.gz")
	if archive == nil || linux.Replace(archive[1]) != vars["ARCHIVE"] {
		fail("ARCHIVE=%q is not the matrix's Linux amd64 archive %v", vars["ARCHIVE"], archive)
	}

	base := regexp.MustCompile(`s#(https://[^#\[]+)\[`).FindStringSubmatch(workflow)
	if base == nil || strings.ReplaceAll(base[1], `\.`, ".")+"v${VERSION}" != vars["BASE"] {
		fail("BASE=%q is not the release download URL of the install matrix %v", vars["BASE"], base)
	}

	return problems
}

// TestQuickStartMatchesInstallMatrix checks that the README quick start is the
// exact command sequence of the install matrix's release archive channel on
// Linux amd64 (NFR-1.6).
func TestQuickStartMatchesInstallMatrix(t *testing.T) {
	for _, problem := range quickStartProblems(read(t, "README.md"), read(t, ".github/workflows/install-matrix.yml")) {
		t.Error(problem)
	}
}

// TestQuickStartComparisonFails proves that a changed order, argument, path,
// download base or a missing step in either file is found.
func TestQuickStartComparisonFails(t *testing.T) {
	readme, workflow := read(t, "README.md"), read(t, ".github/workflows/install-matrix.yml")
	sha := "sha256sum -c one.txt\n"

	if problems := quickStartProblems(readme, workflow); len(problems) > 0 {
		t.Fatalf("the unchanged files must match before a mutation can count: %v", problems)
	}

	for name, files := range map[string][2]string{
		"README order":         {strings.Replace(strings.Replace(readme, sha, "", 1), "./bin/secruna version\n", "./bin/secruna version\n"+sha, 1), workflow},
		"README extract dir":   {strings.Replace(readme, "-C bin", "-C out", 1), workflow},
		"README scanned path":  {strings.Replace(readme, "report.json .", "report.json src", 1), workflow},
		"README download base": {strings.Replace(readme, "BASE=https://github.com/", "BASE=https://example.com/", 1), workflow},
		"README archive":       {strings.Replace(readme, "_linux_amd64.tar.gz", "_linux_arm64.tar.gz", 1), workflow},
		"README missing step":  {strings.Replace(readme, `[ "$(grep -c . one.txt)" -eq 1 ]`+"\n", "", 1), workflow},
		"matrix new step":      {readme, strings.Replace(workflow, "      verify_sig \"$dir\" ||", "      chmod 600 \"$dir/one.txt\"\n            verify_sig \"$dir\" ||", 1)},
		"matrix flag":          {readme, strings.Replace(workflow, "scan --quiet --deterministic", "scan --quiet", 1)},
	} {
		if files[0] == readme && files[1] == workflow {
			t.Errorf("%s: the mutation did not apply", name)
		} else if len(quickStartProblems(files[0], files[1])) == 0 {
			t.Errorf("%s: no problem found, want one", name)
		}
	}
}
