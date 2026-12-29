// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // G505: git object names, not security
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// An unknown check must never look like a passed gate. Names are
// case-sensitive.
func TestUnknownChecksFailClosed(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{nil, {"Structure"}, {"Claims"}, {"no-such-check"}, {""}} {
		var stdout, stderr bytes.Buffer

		if code := run(context.Background(), args, &stdout, &stderr); code != kit.ExitCannotRun {
			t.Errorf("run(%q) = %d, want %d", args, code, kit.ExitCannotRun)
		}

		if !strings.Contains(stderr.String(), "known checks: boundary, change-guard, changelog, claims, commit-messages, cooling-off, deps, egress, frameworks, fuzzlist, headers, langfreeze, layout, licences, names, negative-controls, npmscripts, ownerids, platform-gate, required-tests, structure, tag-verify, vulns, workflows") {
			t.Errorf("run(%q) stderr = %q, want the sorted list of checks", args, stderr.String())
		}
	}
}

func TestDispatcherRunsFrameworkLifecycleGate(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"frameworks", "-mappings", "frameworks/testdata/edited/head", "-base", "frameworks/testdata/edited/base"}, &stdout, &stderr)
	if code != kit.ExitViolation || !strings.Contains(stdout.String(), "released-file-edited-not-versioned") {
		t.Fatalf("frameworks = %d, stdout %q, stderr %q; want a released-file violation", code, stdout.String(), stderr.String())
	}
}

// The dispatcher knows "structure": the answer comes from the
// check itself, which refuses an argument.
func TestDispatcherKnowsStructure(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	code := run(context.Background(), []string{"structure", "x"}, &stdout, &stderr)
	if code != kit.ExitCannotRun || stderr.String() != "structure: takes no arguments\n" {
		t.Errorf("run(structure x) = %d, stderr %q; want 2 and the refusal of the check", code, stderr.String())
	}
}

// The dispatcher knows "claims": the answer comes from the check
// itself, which refuses an argument.
func TestDispatcherKnowsClaims(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	code := run(context.Background(), []string{"claims", "x"}, &stdout, &stderr)
	if code != kit.ExitCannotRun || stderr.String() != "claims: unexpected argument \"x\"\n" {
		t.Errorf("run(claims x) = %d, stderr %q; want 2 and the refusal of the check", code, stderr.String())
	}
}

// The dispatcher knows "fuzzlist": the answer comes from the
// check itself, which refuses an argument.
func TestDispatcherKnowsFuzzlist(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	code := run(context.Background(), []string{"fuzzlist", "x"}, &stdout, &stderr)
	if code != kit.ExitCannotRun || stderr.String() != "fuzzlist: unexpected argument \"x\"\n" {
		t.Errorf("run(fuzzlist x) = %d, stderr %q; want 2 and the refusal of the check", code, stderr.String())
	}
}

// The dispatcher knows "boundary" (ADR 0030): the answer comes from the
// check itself, which refuses an argument.
func TestDispatcherKnowsBoundary(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	code := run(context.Background(), []string{"boundary", "x"}, &stdout, &stderr)
	if code != kit.ExitCannotRun || stderr.String() != "boundary: usage: boundary [-root DIR]\n" {
		t.Errorf("run(boundary x) = %d, stderr %q; want 2 and the refusal of the check", code, stderr.String())
	}
}

// The dispatcher knows "langfreeze": the answer comes from the check itself,
// which refuses an argument.
func TestDispatcherKnowsLangfreeze(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	code := run(context.Background(), []string{"langfreeze", "x"}, &stdout, &stderr)
	if code != kit.ExitCannotRun || stderr.String() != "langfreeze: usage: langfreeze [-root DIR] [-record]\n" {
		t.Errorf("run(langfreeze x) = %d, stderr %q; want 2 and the refusal of the check", code, stderr.String())
	}
}

// recipe returns the prerequisites and the recipe lines of one Makefile target.
func recipe(t *testing.T, makefile, target string) (prerequisites string, lines []string) {
	t.Helper()

	rows := strings.Split(makefile, "\n")
	for i, row := range rows {
		if !strings.HasPrefix(row, target+":") {
			continue
		}

		prerequisites, _, _ = strings.Cut(strings.TrimPrefix(row, target+":"), "##")
		for _, line := range rows[i+1:] {
			if !strings.HasPrefix(line, "\t") {
				break
			}

			lines = append(lines, strings.TrimSpace(line))
		}

		return prerequisites, lines
	}

	t.Fatalf("Makefile has no target %q", target)

	return "", nil
}

// wiringProblems says why "make check" would not run structure and langfreeze (through
// lint, lint-repo), claims and names as blocking gates, each after printing its name.
// A recipe line must be the bare command: a "-" prefix, "|| true" or an
// .IGNORE target would let make pass after a finding.
func wiringProblems(t *testing.T, makefile string) []string {
	t.Helper()

	var problems []string

	check, _ := recipe(t, makefile, "check")
	lint, _ := recipe(t, makefile, "lint")

	if !slices.Contains(strings.Fields(check), "lint") {
		problems = append(problems, "make check does not run lint")
	}

	if strings.Contains("\n"+makefile, "\n.IGNORE") {
		problems = append(problems, "the Makefile ignores errors through .IGNORE")
	}

	for _, want := range []struct{ deps, target, run, echo string }{
		{lint, "lint-repo", `@"$(CHECKS)" structure`, `@echo "== lint: import-graph rules (structure`},
		{lint, "lint-repo", `@"$(CHECKS)" langfreeze`, `@echo "== lint: policy language`},
		{check, "claims", `@"$(CHECKS)" claims`, `@echo "== claims"`},
		{check, "names", `@"$(CHECKS)" names -commits`, `@echo "== names"`},
	} {
		if !slices.Contains(strings.Fields(want.deps), want.target) {
			problems = append(problems, "make check does not reach the target "+want.target)
		}

		_, lines := recipe(t, makefile, want.target)
		echo := slices.IndexFunc(lines, func(line string) bool { return strings.HasPrefix(line, want.echo) })

		if echo < 0 || slices.Index(lines, want.run) < echo {
			problems = append(problems, fmt.Sprintf("target %s does not print %q and then run exactly %q:\n%s",
				want.target, want.echo, want.run, strings.Join(lines, "\n")))
		}
	}

	return problems
}

// make check runs structure, langfreeze, claims and names, and prints the name of each
// before it runs (read from the Makefile, because running make inside the unit
// tests would recurse).
func TestMakeCheckRunsStructureClaimsAndNames(t *testing.T) {
	t.Parallel()

	content, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatalf("read the Makefile: %v", err)
	}

	makefile := string(content)

	for _, problem := range wiringProblems(t, makefile) {
		t.Error(problem)
	}

	// Negative control: each edit silences or unblocks one gate and is caught.
	for name, edit := range map[string]struct{ from, to string }{
		"structure name not printed":  {"\t@echo \"== lint: import-graph rules (structure", "\t@echo \"== lint: import-graph rules ("},
		"structure errors ignored":    {`@"$(CHECKS)" structure`, `@-"$(CHECKS)" structure`},
		"langfreeze name not printed": {"\t@echo \"== lint: policy language", "\t@echo \"== lint: "},
		"langfreeze errors ignored":   {`@"$(CHECKS)" langfreeze`, `@-"$(CHECKS)" langfreeze`},
		"claims name not printed":     {"\t@echo \"== claims\"\n", ""},
		"claims errors ignored":       {`@"$(CHECKS)" claims`, `@-"$(CHECKS)" claims`},
		"claims exit code dropped":    {`@"$(CHECKS)" claims`, `@"$(CHECKS)" claims || true`},
		"claims commented out":        {`@"$(CHECKS)" claims`, `@# "$(CHECKS)" claims`},
		"claims not reached":          {"required-tests claims names names-self-test ownerids ownerids-self-test commit-messages", "required-tests names names-self-test ownerids ownerids-self-test commit-messages"},
		"names errors ignored":        {`@"$(CHECKS)" names -commits`, `-@"$(CHECKS)" names -commits`},
		"errors ignored by target":    {"\nclaims: repo-checks", "\n.IGNORE: claims\nclaims: repo-checks"},
	} {
		broken := strings.Replace(makefile, edit.from, edit.to, 1)
		if broken == makefile {
			t.Errorf("%s: the edit does not apply to the Makefile", name)
		} else if len(wiringProblems(t, broken)) == 0 {
			t.Errorf("%s: not caught", name)
		}
	}
}

// jobBlock returns the text of one job of a workflow file: from its key at
// two spaces of indentation to the next key at that indentation.
func jobBlock(t *testing.T, workflow, job string) string {
	t.Helper()

	_, block, found := strings.Cut(workflow, "\n  "+job+":\n")
	if !found {
		t.Fatalf("the workflow has no job %q", job)
	}

	for i := 0; i+3 < len(block); i++ {
		if block[i] == '\n' && block[i+1:i+3] == "  " && block[i+3] != ' ' && block[i+3] != '\n' && block[i+3] != '#' {
			return block[:i]
		}
	}

	return block
}

// Integration test of the names job (SEC-131, NFR-0.8). Each job of names.yml that runs the check receives the
// list only from the secret, and never prints the variable. Every command
// those jobs run (make names = "names -commits"; on pull requests "-text" over
// the messages and "-root" over the change), with the secret unset (GitHub
// passes an unset secret as an empty value), fails with exit code 2 and
// "deny-list missing: failing closed".
// Not parallel: it sets an environment variable.
func TestNamesJobFailsClosedWithoutTheSecret(t *testing.T) {
	content, err := os.ReadFile("../../.github/workflows/names.yml")
	if err != nil {
		t.Fatalf("read names.yml: %v", err)
	}

	makefile, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatalf("read the Makefile: %v", err)
	}

	if _, lines := recipe(t, string(makefile), "names"); !slices.Contains(lines, `@"$(CHECKS)" names -commits`) {
		t.Errorf("target names does not run names -commits:\n%s", strings.Join(lines, "\n"))
	}

	for job, commands := range map[string][]string{
		"denylist":     {"run: make names"},
		"pull-request": {namesCommand + ` names -text "$RUNNER_TEMP/pull.txt"`, namesCommand + ` names -root "$TREE"`},
	} {
		block := jobBlock(t, string(content), job)

		if !strings.Contains(block, "SECRUNA_DENYLIST: ${{ secrets.SECRUNA_DENYLIST }}") || !strings.Contains(block, "environment: names") {
			t.Errorf("job %s does not take the list from the secret of the environment names", job)
		}

		for _, command := range commands {
			if !strings.Contains(block, command) {
				t.Errorf("job %s does not run %s", job, command)
			}
		}

		for _, leak := range []string{"$SECRUNA_DENYLIST", "${SECRUNA_DENYLIST", "set -x", "printenv", "env |", "ACTIONS_STEP_DEBUG"} {
			if strings.Contains(block, leak) {
				t.Errorf("job %s contains %q, which could print the list", job, leak)
			}
		}
	}

	text := filepath.Join(t.TempDir(), "pull.txt")
	if err := os.WriteFile(text, []byte("1\n1\ntitle\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("SECRUNA_DENYLIST", "")

	for _, args := range [][]string{{"names", "-commits"}, {"names", "-text", text}, {"names", "-root", t.TempDir()}} {
		var stdout, stderr bytes.Buffer

		code := run(context.Background(), args, &stdout, &stderr)
		if code != kit.ExitCannotRun || !strings.Contains(stderr.String(), "deny-list missing: failing closed") {
			t.Errorf("%q with the secret unset = %d, stderr %q; want %d and the fail-closed message", args, code, stderr.String(), kit.ExitCannotRun)
		}

		if stdout.Len() != 0 {
			t.Errorf("%q: stdout = %q, want nothing without a list", args, stdout.String())
		}
	}
}

// namesCommand is how names.yml calls the check built from the base branch.
const namesCommand = `"$GITHUB_WORKSPACE/.cache/bin/repo-checks"`

// The two commands of the pull-request job report a match by place, line and
// ordinal and never print the term; a .gitignore inside the
// change does not exempt a file, because the job adds the change with
// "git add -f". The list holds synthetic terms only.
// Not parallel: it sets an environment variable.
func TestNamesPullRequestCommandsReportWithoutTheTerm(t *testing.T) {
	terms := []string{"zorblaxquux", "flumpington", "quizzaco", "wibblecorp", "snarfelby"}
	t.Setenv("SECRUNA_DENYLIST", strings.Join(terms, "\n"))

	dir := t.TempDir()
	text := filepath.Join(dir, "pull.txt")
	tree := filepath.Join(dir, "change")

	for name, content := range map[string]string{
		text:                              "2\n1\nfix: a title\nreported by Wibblecorp\n",
		filepath.Join(tree, ".gitignore"): "*\n",
		filepath.Join(tree, "notes.md"):   "a line\nmet the snarfelby team\n",
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, args := range [][]string{{"init", "-q"}, {"add", "-f", "-A"}} {
		git := exec.CommandContext(context.Background(), "git", append([]string{"-C", tree}, args...)...)
		git.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)

		if out, err := git.CombinedOutput(); err != nil {
			t.Fatalf("git %q: %v: %s", args, err, out)
		}
	}

	for args, want := range map[string]string{
		"-text " + text: "pull.txt:4: deny-list term #4",
		"-root " + tree: "notes.md:2: deny-list term #5",
	} {
		var stdout, stderr bytes.Buffer

		code := run(context.Background(), append([]string{"names"}, strings.Fields(args)...), &stdout, &stderr)
		output := stdout.String() + stderr.String()

		if code != kit.ExitViolation || !strings.Contains(output, want) {
			t.Errorf("names %s = %d, output %q; want %d and %q", args, code, output, kit.ExitViolation, want)
		}

		for _, term := range terms {
			if strings.Contains(strings.ToLower(output), term) {
				t.Errorf("names %s discloses a term: %q", args, output)
			}
		}
	}
}

// fetchStep is the step of the pull-request job of names.yml that reads the
// change through the API, and the job's own environment.
func fetchStep(t *testing.T) (script string, env map[string]string) {
	t.Helper()

	content, err := os.ReadFile("../../.github/workflows/names.yml")
	if err != nil {
		t.Fatalf("read names.yml: %v", err)
	}

	var workflow struct {
		Jobs map[string]struct {
			Env   map[string]string
			Steps []struct{ Name, Run string }
		}
	}

	if err := yaml.Unmarshal(content, &workflow); err != nil {
		t.Fatalf("parse names.yml: %v", err)
	}

	job := workflow.Jobs["pull-request"]
	for _, step := range job.Steps {
		if strings.HasPrefix(step.Name, "Read the change through the API") {
			return step.Run, job.Env
		}
	}

	t.Fatal("names.yml: the pull-request job has no step that reads the change through the API")

	return "", nil
}

// The fetch step of the fork job, executed with a gh double that serves the
// API answers after their --jq filter: it fails closed with exit code 2 when
// a count is absent or not a number, when the file list is incomplete, when a
// path is refused (control characters included), when an entry cannot be read
// as a file (a submodule), when a file or the whole change is too large, when
// the content served for a file is not the blob the list names and when git
// refuses a path. It otherwise adds every file to the index, those a
// .gitignore of the change hides as well. Git runs without system and global
// configuration in every step of the job, so a .gitattributes of the change
// starts no filter program that the runner's configuration defines.
func TestNamesPullRequestFetchStepFailsClosed(t *testing.T) {
	t.Parallel()

	script, env := fetchStep(t)
	if env["GIT_CONFIG_NOSYSTEM"] != "1" || env["GIT_CONFIG_GLOBAL"] != "/dev/null" {
		t.Errorf("the pull-request job does not isolate git from the system and global configuration for every step: env = %v", env)
	}

	// The contents that the gh double serves, each under its git object name.
	const ignore, hidden, filter = "*\n", "a hidden line\n", "* filter=canary\n"

	blobName := func(content string) string {
		sum := sha1.Sum([]byte("blob " + strconv.Itoa(len(content)) + "\x00" + content)) //nolint:gosec // G401: the object name of git

		return hex.EncodeToString(sum[:])
	}
	ignoreBlob, hiddenBlob, filterBlob := blobName(ignore), blobName(hidden), blobName(filter)

	encode := func(path string) string { return base64.StdEncoding.EncodeToString([]byte(path)) }
	files := strings.Join([]string{
		"added\t" + ignoreBlob + "\t" + encode(".gitignore"),
		"modified\t" + hiddenBlob + "\t" + encode("docs/hidden.md"),
		"removed\tb3\t" + encode("gone.md"),
	}, "\n") + "\n"

	const megabyte = 1 << 20

	added := func(blob string, count int) string {
		var list strings.Builder
		for i := range count {
			list.WriteString("added\t" + blob + "\t" + encode("big/"+strconv.Itoa(i)) + "\n")
		}

		return list.String()
	}

	over, full := strings.Repeat("a", 10*megabyte+1), strings.Repeat("a", 10*megabyte)
	overBlob, fullBlob := blobName(over), blobName(full)
	// Per case: the blobs served besides the small ones, and what the output must explain.
	large := map[string]map[string]string{
		"file too large":      {overBlob: over},
		"change too large":    {fullBlob: full},
		"change at the limit": {fullBlob: full},
	}
	explains := map[string]string{
		"submodule entry":    "object c0ffee",
		"file too large":     "larger than 10 MB",
		"change too large":   "50 MB in total",
		"path git refuses":   "git cannot add",
		"content of no blob": "not the listed blob",
		"blob not served":    "object absent",
	}
	indexed := map[string][]string{
		"complete change":     {".gitignore", "docs/hidden.md"},
		"change at the limit": {"big/0", "big/1", "big/2", "big/3", "big/4"},
		"names a filter":      {".gitattributes", "docs/hidden.md"},
	}

	for name, tc := range map[string]struct {
		pull, files string
		want        int
	}{
		"complete change":       {"3\n1\ntitle\n", files, 0},
		"submodule entry":       {"1\n1\ntitle\n", "added\tc0ffee\t" + encode("vendor/dep") + "\n", 2},
		"file too large":        {"1\n1\ntitle\n", added(overBlob, 1), 2},
		"change too large":      {"6\n1\ntitle\n", added(fullBlob, 6), 2},
		"change at the limit":   {"5\n1\ntitle\n", added(fullBlob, 5), 0},
		"count is null":         {"null\n1\ntitle\n", files, 2},
		"count is empty":        {"\n1\ntitle\n", files, 2},
		"commits not a number":  {"3\nmany\ntitle\n", files, 2},
		"count overflows":       {"99999999999999999999\n1\ntitle\n", files, 2},
		"too many commits":      {"3\n251\ntitle\n", files, 2},
		"incomplete file list":  {"4\n1\ntitle\n", files, 2},
		"path with a newline":   {"1\n1\ntitle\n", "added\tb1\t" + encode("docs/x.md\n") + "\n", 2},
		"path with a tab":       {"1\n1\ntitle\n", "added\tb1\t" + encode("docs/x\t.md") + "\n", 2},
		"path out of the tree":  {"1\n1\ntitle\n", "added\tb1\t" + encode("docs/../../x.md") + "\n", 2},
		"path into a git store": {"1\n1\ntitle\n", "added\tb1\t" + encode("a/.git/config") + "\n", 2},
		"content of no blob":    {"1\n1\ntitle\n", "added\tother\t" + encode("docs/x.md") + "\n", 2},
		"blob not served":       {"1\n1\ntitle\n", "added\tabsent\t" + encode("docs/x.md") + "\n", 2},
		// git refuses the NTFS short name of .git on every system; a case variant such as .GIT is
		// skipped without an error where core.ignorecase is set (macOS), so it is not used here.
		"path git refuses": {"1\n1\ntitle\n", "added\t" + ignoreBlob + "\t" + encode("a/git~1/config") + "\n", 2},
		"names a filter":   {"2\n1\ntitle\n", "added\t" + filterBlob + "\t" + encode(".gitattributes") + "\nadded\t" + hiddenBlob + "\t" + encode("docs/hidden.md") + "\n", 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			for rel, content := range map[string]string{
				"api/pull": tc.pull, "api/files": tc.files, "api/commits": "A U Thor\na@example.com\nC O Mitter\nc@example.com\nfix: a change\n",
				"api/blob-" + ignoreBlob: ignore, "api/blob-" + hiddenBlob: hidden, "api/blob-" + filterBlob: filter,
				"api/blob-other": `{"encoding":"base64","content":"YSBoaWRkZW4gbGluZQo="}`,
				"bin/gh":         namesGhDouble, "tmp/.keep": "",
				".gitconfig": "[filter \"canary\"]\n\tclean = touch \\\"$HOME/filter-ran\\\" && cat\n",
			} {
				writeTestFile(t, filepath.Join(dir, rel), content)
			}

			for blob, content := range large[name] {
				writeTestFile(t, filepath.Join(dir, "api", "blob-"+blob), content)
			}

			if err := os.Chmod(filepath.Join(dir, "bin", "gh"), 0o700); err != nil {
				t.Fatal(err)
			}

			cmd := exec.CommandContext(t.Context(), "bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script)
			cmd.Env = []string{
				"PATH=" + filepath.Join(dir, "bin") + ":/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin", "HOME=" + dir,
				"API=" + filepath.Join(dir, "api"), "RUNNER_TEMP=" + filepath.Join(dir, "tmp"), "REPO=o/r", "PR=7",
			}
			for key, value := range env {
				cmd.Env = append(cmd.Env, key+"="+value)
			}

			out, err := cmd.CombinedOutput()
			if code := cmd.ProcessState.ExitCode(); code != tc.want {
				t.Fatalf("exit code = %d (%v), want %d:\n%s", code, err, tc.want, out)
			}

			if tc.want != 0 {
				if !strings.Contains(string(out), "failing closed") || !strings.Contains(string(out), explains[name]) {
					t.Errorf("output does not say that it fails closed and why (%q):\n%s", explains[name], out)
				}

				return
			}

			if _, err := os.Stat(filepath.Join(dir, "filter-ran")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("git add started the filter program of the user configuration (stat: %v)", err)
			}

			list := exec.CommandContext(t.Context(), "git", "-C", filepath.Join(dir, "tmp", "change"), "ls-files")
			list.Env = cmd.Env

			listed, err := list.Output()
			if err != nil {
				t.Fatalf("git ls-files: %v", err)
			}

			if got := strings.Fields(string(listed)); !slices.Equal(got, indexed[name]) {
				t.Errorf("files in the index = %q, want those that are not removed: %q", got, indexed[name])
			}
		})
	}
}

// namesGhDouble answers "gh api" from the files under $API by endpoint.
const namesGhDouble = `#!/bin/sh
for arg in "$@"; do case "$arg" in repos/*) endpoint=$arg ;; esac; done
case "$endpoint" in
  repos/o/r/pulls/7) cat "$API/pull" ;;
  repos/o/r/pulls/7/files\?*) cat "$API/files" ;;
  repos/o/r/pulls/7/commits\?*) cat "$API/commits" ;;
  repos/o/r/git/blobs/*) cat "$API/blob-${endpoint##*/}" ;;
  *) echo "gh double: unknown endpoint" >&2; exit 1 ;;
esac
`

func writeTestFile(t *testing.T, name, content string) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// make check runs the required-tests manifest check (gate G15), and CI runs
// the same target in the job "security / required-tests".
func TestMakeCheckAndCIRunRequiredTests(t *testing.T) {
	t.Parallel()

	makefile, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatalf("read the Makefile: %v", err)
	}

	check, _ := recipe(t, string(makefile), "check")
	if !slices.Contains(strings.Fields(check), "required-tests") {
		t.Errorf("make check does not run required-tests")
	}

	_, lines := recipe(t, string(makefile), "required-tests")
	if joined := strings.Join(lines, "\n"); !strings.Contains(joined, `"$(CHECKS)" required-tests -report`) {
		t.Errorf("target required-tests does not run the check on a report:\n%s", joined)
	}

	security, err := os.ReadFile("../../.github/workflows/security.yml")
	if err != nil {
		t.Fatalf("read security.yml: %v", err)
	}

	if job := jobBlock(t, string(security), "required-tests"); !strings.Contains(job, "run: make required-tests") {
		t.Errorf("the job required-tests does not run make required-tests:\n%s", job)
	}
}

// claimsJobProblems says why the job "ci / claims" would not run make claims as
// a blocking step.
func claimsJobProblems(t *testing.T, workflow string) []string {
	t.Helper()

	var (
		problems []string
		runs     bool
	)

	job := jobBlock(t, workflow, "claims")
	if !strings.HasPrefix(job, "    name: claims\n") {
		problems = append(problems, "the job claims is not named claims")
	}

	for _, line := range strings.Split(job, "\n") {
		key := strings.TrimPrefix(strings.TrimSpace(line), "- ")

		switch {
		case key == "run: make claims":
			runs = true
		case strings.HasPrefix(key, "continue-on-error:"), strings.HasPrefix(key, "if:"):
			problems = append(problems, "the job claims can pass without the check: "+key)
		}
	}

	if !runs {
		problems = append(problems, "the job claims does not run exactly make claims:\n"+job)
	}

	return problems
}

// CI runs the same target in the job "ci / claims".
func TestCIRunsClaims(t *testing.T) {
	t.Parallel()

	content, err := os.ReadFile("../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}

	workflow := string(content)

	for _, problem := range claimsJobProblems(t, workflow) {
		t.Error(problem)
	}

	// Negative control: each edit makes the job pass without the check.
	const (
		head = "\n  claims:\n    name: claims\n"
		step = "        run: make claims\n"
	)

	for name, edit := range map[string]struct{ from, to string }{
		"job continues on error":  {head, head + "    continue-on-error: true\n"},
		"step continues on error": {step, step + "        continue-on-error: true\n"},
		"job is conditional":      {head, head + "    if: false\n"},
		"step is conditional":     {step, "        if: false\n" + step},
		"exit code dropped":       {step, "        run: make claims || true\n"},
		"step removed":            {step, ""},
	} {
		broken := strings.Replace(workflow, edit.from, edit.to, 1)
		if broken == workflow {
			t.Errorf("%s: the edit does not apply to ci.yml", name)
		} else if len(claimsJobProblems(t, broken)) == 0 {
			t.Errorf("%s: not caught", name)
		}
	}
}

// writeWorkflows creates a repository root with the workflow policy file and
// the workflow files, for the structure test of the check "workflows".
// privileged is a minimal pull_request_target workflow that executes nothing
// of the change.
const privileged = "on:\n  pull_request_target:\npermissions: {}\njobs:\n  guard:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: make repo-checks\n"

func writeWorkflows(t *testing.T, ci, platforms string) string {
	t.Helper()

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".github", "workflows"), 0o750); err != nil {
		t.Fatal(err)
	}

	for _, file := range []struct{ name, content string }{
		{".github/workflow-policy.yaml", "allowed_actions:\n  - actions/checkout\n"},
		{".github/workflows/ci.yml", ci},
		{".github/workflows/platforms.yml", platforms},
		{".github/workflows/names.yml", privileged},
		{".github/workflows/guard.yml", privileged},
	} {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(file.name)), []byte(file.content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return root
}

// The check "workflows" refuses a macOS or Windows runner in ci.yml and a
// self-hosted runner in platforms.yml (ADR 0026 item 6), and the
// repository's own workflows pass it.
func TestWorkflowsPlacesRunners(t *testing.T) {
	t.Parallel()

	const (
		ci        = "on:\n  pull_request:\npermissions: {}\njobs:\n  test:\n    runs-on: ubuntu-24.04\n"
		platforms = "on:\n  pull_request:\npermissions: {}\njobs:\n  macos:\n    runs-on: macos-15\n  windows:\n    runs-on: windows-2025\n" +
			"  gate:\n    needs: [plan, macos, windows]\n    if: always()\n    runs-on: ubuntu-24.04\n    steps:\n" +
			"      - env:\n          MACOS: ${{ needs.macos.result }}\n          WINDOWS: ${{ needs.windows.result }}\n" +
			"        run: tools/go run ./tools/repo-checks platform-gate\n          -macos \"$MACOS\" -windows \"$WINDOWS\"\n"
	)

	for _, test := range []struct {
		name, ci, platforms string
		want                int
	}{
		{"clean", ci, platforms, kit.ExitClean},
		{"macos in ci.yml", strings.Replace(ci, "ubuntu-24.04", "macos-15", 1), platforms, kit.ExitViolation},
		{"windows in ci.yml", strings.Replace(ci, "ubuntu-24.04", "windows-2025", 1), platforms, kit.ExitViolation},
		{"self-hosted in platforms.yml", ci, strings.Replace(platforms, "macos-15", "[self-hosted, macos]", 1), kit.ExitViolation},
		{"PC labels in platforms.yml", ci, strings.Replace(platforms, "macos-15", "[linux, x64, secruna-ephemeral]", 1), kit.ExitViolation},
		{"runner group in platforms.yml", ci, strings.Replace(platforms, "windows-2025", "{group: pc-runners}", 1), kit.ExitViolation},
		{"gate without if: always()", ci, strings.Replace(platforms, "    if: always()\n", "", 1), kit.ExitViolation},
	} {
		var stdout, stderr bytes.Buffer

		root := writeWorkflows(t, test.ci, test.platforms)
		if code := run(context.Background(), []string{"workflows", "-root", root}, &stdout, &stderr); code != test.want {
			t.Errorf("%s: workflows = %d, want %d\nstdout: %s\nstderr: %s", test.name, code, test.want, stdout.String(), stderr.String())
		}
	}

	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"workflows", "-root", "../.."}, &stdout, &stderr); code != kit.ExitClean {
		t.Errorf("workflows on the repository = %d, want 0\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
	}
}

// The dispatcher knows "platform-gate": the answer comes from the
// gate itself, which refuses to run without an event.
func TestDispatcherKnowsPlatformGate(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	code := run(context.Background(), []string{"platform-gate"}, &stdout, &stderr)
	if code != kit.ExitCannotRun || !strings.HasPrefix(stderr.String(), "platform-gate: ") {
		t.Errorf("run(platform-gate) = %d, stderr %q; want 2 and the refusal of the gate", code, stderr.String())
	}
}

// make check runs the dependency gates (lock drift, install
// scripts, cooling-off period), make gen regenerates THIRD_PARTY_NOTICES from
// the tracked manifests, make licences runs the licence gate, and CI runs the
// same targets in the jobs "security / deps" and "security / licences". The
// deps job installs nothing it does not use, passes the labels as a JSON
// array, and runs again when a label is added or removed.
func TestMakeCheckAndCIRunDependencyGates(t *testing.T) {
	t.Parallel()

	content, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatalf("read the Makefile: %v", err)
	}

	makefile := string(content)

	check, _ := recipe(t, makefile, "check")
	gen, _ := recipe(t, makefile, "gen")

	if !slices.Contains(strings.Fields(check), "deps") || !slices.Contains(strings.Fields(gen), "gen-notices") {
		t.Errorf("make check does not run deps, or make gen does not run gen-notices")
	}

	for target, runs := range map[string][]string{
		"deps":        {`"$(CHECKS)" deps drift`, `"$(CHECKS)" deps scripts`, `"$(CHECKS)" deps cooling-off`},
		"gen-notices": {`"$(CHECKS)" deps notices`, "-out THIRD_PARTY_NOTICES"},
		"licences":    {`"$(CHECKS)" deps licences -go`},
	} {
		_, lines := recipe(t, makefile, target)
		for _, run := range runs {
			if joined := strings.Join(lines, "\n"); !strings.Contains(joined, run) {
				t.Errorf("target %s does not run %q:\n%s", target, run, joined)
			}
		}
	}

	// DEPS_BASE comes from the environment: git must never read it as an option.
	if _, lines := recipe(t, makefile, "deps"); strings.Count(strings.Join(lines, "\n"), `git show --end-of-options "$$base:`) != 2 ||
		strings.Count(strings.Join(lines, "\n"), "git show") != 2 {
		t.Errorf("target deps passes DEPS_BASE to git without --end-of-options:\n%s", strings.Join(lines, "\n"))
	}

	security, err := os.ReadFile("../../.github/workflows/security.yml")
	if err != nil {
		t.Fatalf("read security.yml: %v", err)
	}

	job := jobBlock(t, string(security), "deps")
	for _, want := range []string{"run: make deps", "run: make generated", "DEPS_LABELS: ${{ toJSON(github.event.pull_request.labels.*.name) }}"} {
		if !strings.Contains(job, want) {
			t.Errorf("the job deps lacks %q:\n%s", want, job)
		}
	}

	for _, unused := range []string{"go-licenses", "web-install", "setup-node", "allow-list"} {
		if strings.Contains(job, unused) {
			t.Errorf("the job deps mentions %q, which none of its steps uses:\n%s", unused, job)
		}
	}

	if !strings.Contains(string(security), "pull_request:\n    types: [opened, synchronize, reopened, labeled, unlabeled]\n") {
		t.Errorf("security.yml does not run again when a pull-request label changes")
	}
}

// The dispatcher knows "deps": the answer comes from the check
// itself, which refuses an unknown command.
func TestDispatcherKnowsDeps(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	code := run(context.Background(), []string{"deps", "x"}, &stdout, &stderr)
	if code != kit.ExitCannotRun || !strings.HasPrefix(stderr.String(), "deps: unknown command") {
		t.Errorf("run(deps x) = %d, stderr %q; want 2 and the refusal of the check", code, stderr.String())
	}
}

// The owner-identifier check (NFR-0.8) runs in make check, in
// both commit hooks and in both checking jobs of names.yml. Each job takes the
// list only from the secret of the environment names, never prints it, and
// the job on pull requests runs the check built from the base branch on the
// change read as data (the fork design). The command, with the
// secret unset, fails with exit code 2 and the fail-closed message.
// Not parallel: it sets an environment variable.
func TestOwnerIDsRunsEverywhereAndFailsClosed(t *testing.T) {
	makefile, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatalf("read the Makefile: %v", err)
	}

	check, _ := recipe(t, string(makefile), "check")
	for _, target := range []string{"ownerids", "ownerids-self-test"} {
		if !slices.Contains(strings.Fields(check), target) {
			t.Errorf("make check does not run %s", target)
		}
	}

	if _, lines := recipe(t, string(makefile), "ownerids"); !slices.Contains(lines, `@"$(CHECKS)" ownerids -commits`) {
		t.Errorf("target ownerids does not run the check over files and history:\n%s", strings.Join(lines, "\n"))
	}

	for hook, command := range map[string]string{
		"pre-commit": "tools/go run ./tools/repo-checks ownerids\n",
		"commit-msg": `tools/go run ./tools/repo-checks ownerids -text "$1"` + "\n",
	} {
		content, err := os.ReadFile("../../.githooks/" + hook)
		if err != nil {
			t.Fatalf("read the hook %s: %v", hook, err)
		}

		if !strings.Contains(string(content), command) {
			t.Errorf("the hook %s does not run %q", hook, command)
		}
	}

	workflow, err := os.ReadFile("../../.github/workflows/names.yml")
	if err != nil {
		t.Fatalf("read names.yml: %v", err)
	}

	for job, command := range map[string]string{
		"denylist":     "run: make ownerids",
		"pull-request": namesCommand + ` ownerids -root "$TREE"`,
	} {
		block := jobBlock(t, string(workflow), job)

		if !strings.Contains(block, "SECRUNA_OWNER_IDS: ${{ secrets.SECRUNA_OWNER_IDS }}") || !strings.Contains(block, "environment: names") {
			t.Errorf("job %s does not take the owner-identifier list from the secret of the environment names", job)
		}

		if !strings.Contains(block, command) {
			t.Errorf("job %s does not run %s", job, command)
		}

		for _, leak := range []string{"$SECRUNA_OWNER_IDS", "${SECRUNA_OWNER_IDS", "set -x", "printenv", "env |", "ACTIONS_STEP_DEBUG"} {
			if strings.Contains(block, leak) {
				t.Errorf("job %s contains %q, which could print the list", job, leak)
			}
		}
	}

	if block := jobBlock(t, string(workflow), "pull-request"); strings.Contains(block, "ref:") || strings.Contains(block, "head.sha") || strings.Contains(block, "git fetch") {
		t.Errorf("job pull-request checks out or fetches the change")
	}

	if block := jobBlock(t, string(workflow), "self-test"); !strings.Contains(block, "run: make ownerids-self-test\n") || strings.Contains(block, "secrets.") {
		t.Errorf("job self-test does not run make ownerids-self-test, or it takes a secret")
	}

	t.Setenv("SECRUNA_OWNER_IDS", "")

	var stdout, stderr bytes.Buffer

	code := run(context.Background(), []string{"ownerids", "-root", "../.."}, &stdout, &stderr)
	if code != kit.ExitCannotRun || !strings.Contains(stderr.String(), "owner-identifier list missing: failing closed") {
		t.Fatalf("ownerids with the secret unset = %d, stderr %q; want %d and the fail-closed message", code, stderr.String(), kit.ExitCannotRun)
	}

	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want nothing without a list", stdout.String())
	}
}

// The check "workflows" includes the rule that a
// pull_request_target workflow executes nothing of the change: a step of
// names.yml that runs a fetched file fails it.
func TestWorkflowsRefusesExecutionInPrivilegedWorkflows(t *testing.T) {
	t.Parallel()

	const (
		ci        = "on:\n  pull_request:\npermissions: {}\njobs:\n  test:\n    runs-on: ubuntu-24.04\n"
		platforms = "on:\n  pull_request:\npermissions: {}\njobs:\n  macos:\n    runs-on: macos-15\n"
	)

	root := writeWorkflows(t, ci, platforms)
	broken := strings.Replace(privileged, "make repo-checks", `bash "$RUNNER_TEMP/change/x.sh"`, 1)

	if err := os.WriteFile(filepath.Join(root, ".github", "workflows", "names.yml"), []byte(broken), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"workflows", "-root", root}, &stdout, &stderr); code != kit.ExitViolation || !strings.Contains(stdout.String(), "names.yml") {
		t.Errorf("workflows = %d, want %d naming names.yml\nstdout: %s\nstderr: %s", code, kit.ExitViolation, stdout.String(), stderr.String())
	}
}

// The dispatcher knows "change-guard" and "cooling-off": the
// answer comes from the checks, which refuse to run without their inputs.
func TestDispatcherKnowsChangeGuardAndCoolingOff(t *testing.T) {
	t.Parallel()

	for _, check := range []string{"change-guard", "cooling-off"} {
		var stdout, stderr bytes.Buffer

		code := run(context.Background(), []string{check}, &stdout, &stderr)
		if code != kit.ExitCannotRun || !strings.HasPrefix(stderr.String(), check+": ") {
			t.Errorf("run(%s) = %d, stderr %q; want 2 and the refusal of the check", check, code, stderr.String())
		}
	}
}

// parserPackages are the packages whose exported Parse and Decode functions
// read input from outside the process (SEC-4). internal/scan/parse stands for
// every package below it.
func parserPackages(t *testing.T) []string {
	t.Helper()

	packages := []string{
		"internal/guard/adapters/claudecode", "internal/guard/adapters/codex", "internal/guard/adapters/cursor",
		"internal/scan/baseline", "internal/scan/config", "internal/scan/discover/gitindex", "internal/scan/feed",
		"internal/scan/rules", "internal/scan/versions",
		"pkg/action", "pkg/classify", "pkg/policy", "pkg/sign",
	}

	root := filepath.Join("..", "..")

	err := filepath.WalkDir(filepath.Join(root, "internal", "scan", "parse"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.IsDir() {
			return err
		}

		if entry.Name() == "testdata" {
			return filepath.SkipDir
		}

		name, err := filepath.Rel(root, path)
		packages = append(packages, filepath.ToSlash(name))

		return err
	})
	if err != nil {
		t.Fatalf("list the scan parsers: %v", err)
	}

	return packages
}

// notFromOutside names the exported Parse* functions of these packages that
// read nothing from outside the process, and why.
func notFromOutside() map[string]string {
	return map[string]string{
		"internal/scan/baseline ParseUnitMap":       "values of a command-line flag of the user",
		"internal/scan/discover/gitindex ParseSpec": "test helper: the committed tree.git-index.yaml fixtures",
		"pkg/classify ParseVectors":                 "test helper: the committed parse vectors",
	}
}

// unfuzzed returns the exported top-level Parse* and Decode* functions that
// the non-test files declare, and those of them that no Fuzz* function of the
// test files reaches through the functions of the package. files maps a file
// name to its source.
func unfuzzed(t *testing.T, files map[string]string) (declared, missing []string) {
	t.Helper()

	uses := make(map[string][]string) // function, or "." and method, to the names its body uses
	set := token.NewFileSet()

	var queue []string

	for _, name := range slices.Sorted(maps.Keys(files)) {
		file, err := parser.ParseFile(set, name, files[name], parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}

		test := strings.HasSuffix(name, "_test.go")
		own := strings.TrimSuffix(file.Name.Name, "_test")

		for _, decl := range file.Decls {
			function, ok := decl.(*ast.FuncDecl)
			if !ok || function.Body == nil {
				continue
			}

			key := function.Name.Name

			switch {
			case function.Recv != nil:
				key = "." + key
			case test && strings.HasPrefix(key, "Fuzz"):
				queue = append(queue, key)
			case !test && (strings.HasPrefix(key, "Parse") || strings.HasPrefix(key, "Decode")):
				declared = append(declared, key)
			}

			uses[key] = append(uses[key], usedNames(function.Body, own)...)
		}
	}

	reached := make(map[string]bool)

	for ; len(queue) > 0; queue = queue[1:] {
		if name := queue[0]; !reached[name] {
			reached[name] = true
			queue = append(queue, uses[name]...)
		}
	}

	for _, name := range declared {
		if !reached[name] {
			missing = append(missing, name)
		}
	}

	return declared, missing
}

// usedNames returns the names a body uses: a plain name, a name of the package
// own, and "." with the name of a method. A name of another package
// (time.Parse) becomes the last form and so reaches no function.
func usedNames(body ast.Node, own string) []string {
	var names []string

	ast.Inspect(body, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.SelectorExpr:
			if operand, ok := node.X.(*ast.Ident); ok && operand.Name == own {
				names = append(names, node.Sel.Name)
			} else {
				names = append(names, "."+node.Sel.Name)
				names = append(names, usedNames(node.X, own)...)
			}

			return false
		case *ast.Ident:
			names = append(names, node.Name)
		}

		return true
	})

	return names
}

// SEC-4: each exported Parse* or Decode* function of the named packages is run
// by a native fuzz target of its package.
func TestExportedParsersHaveFuzzTargets(t *testing.T) {
	t.Parallel()

	exempt := notFromOutside()
	total := 0

	for _, name := range parserPackages(t) {
		dir := filepath.Join("..", "..", filepath.FromSlash(name))

		sources, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read a named package: %v", err)
		}

		files := make(map[string]string)

		for _, source := range sources {
			if source.IsDir() || !strings.HasSuffix(source.Name(), ".go") {
				continue
			}

			content, err := os.ReadFile(filepath.Join(dir, source.Name()))
			if err != nil {
				t.Fatalf("read a source file: %v", err)
			}

			files[source.Name()] = string(content)
		}

		declared, missing := unfuzzed(t, files)
		total += len(declared)

		for _, function := range missing {
			key := name + " " + function
			if _, ok := exempt[key]; !ok {
				t.Errorf("%s: no Fuzz* function of the package runs %s", name, function)
			}

			delete(exempt, key)
		}
	}

	for key := range exempt {
		t.Errorf("notFromOutside names %s, which is gone or has a target: remove it", key)
	}

	// A list much shorter than today's means that the test no longer sees the parsers.
	if total < 12 {
		t.Errorf("%d exported Parse* and Decode* functions found, want at least 12", total)
	}
}

// NEGATIVE CONTROL: a parser without a target, one that only a unit test
// calls, and one whose name a target uses from another package are reported.
func TestExportedParsersControl(t *testing.T) {
	t.Parallel()

	const source = "package acme\n\nfunc Parse(b []byte) error { return ParseInner(b) }\n" +
		"func ParseInner([]byte) error { return nil }\nfunc DecodeEvent([]byte) error { return nil }\n"

	all := []string{"Parse", "ParseInner", "DecodeEvent"}

	for name, test := range map[string]struct {
		tests string
		want  []string
	}{
		"no test":          {"", all},
		"unit test":        {"func TestParse(t *testing.T) { _ = acme.Parse(nil) }", all},
		"other package":    {"func FuzzTime(f *testing.F) { time.Parse(``, ``) }", all},
		"one target":       {"func FuzzParse(f *testing.F) { f.Fuzz(func(t *testing.T, b []byte) { _ = acme.Parse(b) }) }", all[2:]},
		"through a helper": {"func FuzzAll(f *testing.F) { run(f) }\nfunc run(f *testing.F) { acme.Parse(nil); acme.DecodeEvent(nil) }", nil},
	} {
		declared, missing := unfuzzed(t, map[string]string{"acme.go": source, "acme_test.go": "package acme_test\n\n" + test.tests + "\n"})
		if !slices.Equal(declared, all) || !slices.Equal(missing, test.want) {
			t.Errorf("%s: declared %v, missing %v, want %v", name, declared, missing, test.want)
		}
	}
}

// SEC-5: the list of packages linked into the secruna binary of each release
// operating system holds the RE2 engine of the standard library and none of
// the known engines that backtrack: github.com/dlclark/regexp2 and the
// bindings and ports of PCRE and Oniguruma.
func TestNoBacktrackingRegexpIsLinked(t *testing.T) {
	t.Parallel()

	backtracking := regexp.MustCompile(`(?i)regexp2|pcre|onig|/rubex\b`)

	for _, system := range []string{"darwin", "linux", "windows"} {
		cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "./cmd/secruna")
		cmd.Dir = filepath.Join("..", "..")
		cmd.Env = append(os.Environ(), "GOOS="+system, "CGO_ENABLED=0", "GOPROXY=off", "GOFLAGS=-mod=readonly", "GOWORK=off")

		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: go list -deps: %v", system, err)
		}

		linked := strings.Fields(string(out))
		if !slices.Contains(linked, "regexp") || !slices.Contains(linked, "github.com/secruna/secruna/cmd/secruna") {
			t.Errorf("%s: the list of %d linked packages is not that of the binary", system, len(linked))
		}

		if index := slices.IndexFunc(linked, backtracking.MatchString); index >= 0 {
			t.Errorf("%s: the binary links the backtracking engine %s", system, linked[index])
		}
	}

	// NEGATIVE CONTROL of the pattern.
	for path, want := range map[string]bool{
		"github.com/dlclark/regexp2/v2/syntax": true, "github.com/GRbit/go-pcre": true, "go.elara.ws/pcre": true,
		"github.com/moovweb/rubex": true, "github.com/go-enry/go-oniguruma": true, "regexp": false, "regexp/syntax": false,
	} {
		if backtracking.MatchString(path) != want {
			t.Errorf("backtracking engine %s: %t, want %t", path, !want, want)
		}
	}
}

// SEC-7: the real recipe snapshot-binaries, with a stand-in for "go version
// -m", accepts five clean binaries and stops on a test switch in any of them,
// on the tag testkeys and on a missing binary.
func TestSnapshotScansEveryReleaseBinary(t *testing.T) {
	t.Parallel()

	makefile, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatalf("read the Makefile: %v", err)
	}

	const info = "\tbuild\t-trimpath=true\n"

	binaries := []string{
		"dist/release/secruna_darwin_amd64/secruna", "dist/release/secruna_darwin_arm64/secruna",
		"dist/release/secruna_linux_amd64/secruna", "dist/release/secruna_linux_arm64/secruna",
		"dist/release/secruna_windows_amd64/secruna.exe",
	}

	type scenario struct{ file, content, want string } // want is the reason of the refusal; empty: accepted

	scenarios := map[string]scenario{
		"clean": {},
		"tag testkeys": {
			binaries[3] + ".info", info + "\tbuild\t-tags=netgo,testkeys\n", binaries[3] + ": built with the tag testkeys",
		},
		"binary missing": {binaries[4], "", "4 release binaries, want 5"},
	}
	for _, binary := range binaries {
		scenarios["test switch in "+binary] = scenario{
			binary, "\x7fELF\x00\xff\xfeSECRUNA_TEST_FAULT\x00\x01", binary + ": contains SECRUNA_TEST_",
		}
	}

	for name, test := range scenarios {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			files := map[string]string{
				"Makefile": string(makefile), "go.mod": "module example.test/acme\n\ntoolchain go1.27.4\n", "feed.lock": "feed: none\n",
				"internal/scan/feed/embedded/feed.dsse.json": "",
				"fake-go": "#!/bin/sh\n[ \"$1 $2\" = 'version -m' ] && cat \"$3.info\"\n",
			}
			for _, binary := range binaries {
				files[binary] = "\x7fELF\x00\xff\xfeSECRUNA_HOME\x00\x01"
				files[binary+".info"] = info
			}

			if files[test.file] = test.content; test.content == "" {
				delete(files, test.file)
			}

			dir := t.TempDir()
			for name, content := range files {
				writeTestFile(t, filepath.Join(dir, filepath.FromSlash(name)), content)
			}

			if err := os.Chmod(filepath.Join(dir, "fake-go"), 0o700); err != nil {
				t.Fatal(err)
			}

			cmd := exec.CommandContext(t.Context(), "make", "snapshot-binaries", "GO=./fake-go")
			cmd.Dir = dir
			cmd.Env = []string{"PATH=/usr/bin:/bin", "MAKEFLAGS="}

			out, err := cmd.CombinedOutput()
			if test.want == "" {
				if err != nil || strings.Count(string(out), ": ok\n") != len(binaries) {
					t.Errorf("five clean binaries refused: %v\n%s", err, out)
				}
			} else if err == nil || !strings.Contains(string(out), test.want) {
				t.Errorf("accepted, or refused for another reason than %q: %v\n%s", test.want, err, out)
			}
		})
	}
}
