// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/names"
	"github.com/secruna/secruna/tools/repo-checks/ownerids"
)

// The lists are synthetic. No real name, owner identifier or document name
// may appear here.
const (
	nameList  = "alphaclient\nbravocorp\ncharlie-llc\ndeltagroup\nfrobozzco\n"
	nameWord  = "frobozzco" // entry 5 of nameList
	ownerList = "/home/qzuser\nplughproject\nxyzzy-tool\n0000000000\nquuxholding\n"
	ownerWord = "/home/qzuser" // entry 1 of ownerList
	docList   = "# synthetic document classes\nhold draft-model.md\nhold Tally.md\nprivate ledger.md\nprivate vault/notes/\n"

	apache      = "// Copyright 2026 Acme\n// SPDX-License-Identifier: Apache-2.0\n\npackage x\n"
	proprietary = "// Copyright 2026 Acme\n// SPDX-License-Identifier: LicenseRef-Secruna-Commercial\n\npackage x\n"
)

// token returns a synthetic token. It is assembled at run time so that this
// file holds no text that a secret scanner matches.
func token() string { return "gh" + "p_" + strings.Repeat("k3Jx9QmZ7pLw", 3) }

type repo struct {
	t   *testing.T
	dir string
}

func gitEnv() []string {
	return []string{
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_AUTHOR_NAME=Fixture", "GIT_AUTHOR_EMAIL=fixture@example.com", "GIT_AUTHOR_DATE=2026-01-01T00:00:00Z",
		"GIT_COMMITTER_NAME=Fixture", "GIT_COMMITTER_EMAIL=fixture@example.com", "GIT_COMMITTER_DATE=2026-01-01T00:00:00Z",
	}
}

func (r repo) git(args ...string) string {
	r.t.Helper()

	cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", r.dir}, args...)...)
	cmd.Env = append(os.Environ(), gitEnv()...)

	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %q: %v: %s", args, err, out)
	}

	return strings.TrimSpace(string(out))
}

func (r repo) write(name, content string) {
	r.t.Helper()

	path := filepath.Join(r.dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		r.t.Fatalf("mkdir: %v", err)
	}

	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		r.t.Fatalf("write: %v", err)
	}
}

// commit stages everything and returns the hash of the new commit.
func (r repo) commit(message string) string {
	r.t.Helper()
	r.git("add", "-A")
	r.git("commit", "-q", "--allow-empty", "-m", message)

	return r.git("rev-parse", "HEAD")
}

// cleanRepo has one commit with two source files and one document.
func cleanRepo(t *testing.T) repo {
	t.Helper()

	r := repo{t: t, dir: t.TempDir()}
	r.git("init", "-q", "-b", "main")
	r.write("main.go", apache)
	r.write("integrations/npm/cli/bin/run.js", "// SPDX-License-Identifier: Apache-2.0\nexport {};\n")
	r.write("docs/guide.md", "# Guide\n\nNothing here.\n")
	r.commit("feat: first")

	return r
}

// planted returns a repository whose second commit adds the files and whose
// third commit removes them again: they are in the history, not in the
// working tree. It returns the hash of the second commit.
func planted(t *testing.T, files map[string]string) (repo, string) {
	t.Helper()

	r := cleanRepo(t)
	for name, content := range files {
		r.write(name, content)
	}

	second := r.commit("feat: second")

	for name := range files {
		if err := os.Remove(filepath.Join(r.dir, filepath.FromSlash(name))); err != nil {
			t.Fatalf("remove: %v", err)
		}
	}

	r.commit("fix: remove")

	return r, second
}

// leak is the gitleaks report of one finding. Secret and Match are filled as
// a gitleaks without --redact would fill them: the audit must drop them.
func leak(commit, file string) []byte {
	return fmt.Appendf(nil, `[{"RuleID":"github-pat","File":%q,"StartLine":1,"Commit":%q,"Secret":%q,"Match":%q}]`,
		file, commit, token(), "token = "+token())
}

type result struct {
	code           int
	stdout, stderr string
	report         string
	reportPath     string
}

type fakes struct {
	nameList, ownerList string
	docList             *string // nil: the standard synthetic document list
	leaks               []byte
	leaksErr            error
	checkErr            error
	gotRev              *string
	checked             *string
}

func (f fakes) deps(t *testing.T) deps {
	t.Helper()

	temp := t.TempDir()

	return deps{
		lists: names.Env{
			LookupEnv: func(key string) (string, bool) {
				switch key {
				case names.EnvList:
					return f.nameList, true
				case ownerids.EnvList:
					return f.ownerList, true
				case EnvDocuments:
					if f.docList == nil {
						return docList, true
					}

					return *f.docList, true
				default:
					return "", false
				}
			},
			HomeDir: func() (string, error) { return "", errors.New("no home in tests") },
		},
		gitleaks: func(_ context.Context, _, rev string) ([]byte, error) {
			if f.gotRev != nil {
				*f.gotRev = rev
			}

			return f.leaks, f.leaksErr
		},
		check: func(_ context.Context, _, dir string, _ io.Writer) error {
			if f.checked != nil {
				*f.checked = dir
			}

			return f.checkErr
		},
		now:     func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
		tempDir: func() string { return temp },
		gitEnv:  gitEnv(),
	}
}

func standard() fakes { return fakes{nameList: nameList, ownerList: ownerList, leaks: []byte("[]")} }

// audit runs the command on r with the report in a fresh directory outside r.
func audit(t *testing.T, r repo, f fakes, args ...string) result {
	t.Helper()

	path := filepath.Join(t.TempDir(), "report.md")

	return auditArgs(t, f, path, append([]string{"-root", r.dir, "-report", path}, args...)...)
}

func auditArgs(t *testing.T, f fakes, reportPath string, args ...string) result {
	t.Helper()

	var stdout, stderr bytes.Buffer

	res := result{reportPath: reportPath}
	res.code = run(context.Background(), args, &stdout, &stderr, f.deps(t))
	res.stdout, res.stderr = stdout.String(), stderr.String()

	if content, err := os.ReadFile(reportPath); err == nil {
		res.report = string(content)
	}

	return res
}

// section returns the text of section n of the report, heading included.
func section(t *testing.T, report string, n int) string {
	t.Helper()

	_, rest, ok := strings.Cut(report, fmt.Sprintf("\n## %d. ", n))
	if !ok {
		t.Fatalf("the report has no section %d:\n%s", n, report)
	}

	body, _, _ := strings.Cut(rest, "\n## ")

	return body
}

func wantCode(t *testing.T, res result, want int) {
	t.Helper()

	if res.code != want {
		t.Errorf("exit code = %d, want %d\nstdout: %s\nstderr: %s\nreport:\n%s", res.code, want, res.stdout, res.stderr, res.report)
	}
}

func wantAll(t *testing.T, where, text string, parts ...string) {
	t.Helper()

	for _, part := range parts {
		if !strings.Contains(text, part) {
			t.Errorf("%s does not contain %q:\n%s", where, part, text)
		}
	}
}

// wantSilent fails when any output of the run holds one of the words.
func wantSilent(t *testing.T, res result, words ...string) {
	t.Helper()

	for _, word := range words {
		for where, text := range map[string]string{"report": res.report, "stdout": res.stdout, "stderr": res.stderr} {
			if strings.Contains(strings.ToLower(text), strings.ToLower(word)) {
				t.Errorf("the %s holds a matched word, a secret or a list entry", where)
			}
		}
	}
}

// Acceptance criterion 1: a synthetic token and a deny-listed word that exist
// only in the history fail the audit; the report names the commit and the
// path of each and holds neither the word nor the token.
func TestHistoryOnlySecretAndNameAreReported(t *testing.T) {
	t.Parallel()

	r, second := planted(t, map[string]string{
		"config.txt": "token = \"" + token() + "\"\n",
		"notes.txt":  "first line\ncontact: " + strings.ToUpper(nameWord) + " support\n",
	})

	var rev string

	f := standard()
	f.leaks, f.gotRev = leak(second, "config.txt"), &rev
	res := audit(t, r, f)

	wantCode(t, res, kit.ExitViolation)

	if rev != "--all" {
		t.Errorf("gitleaks was asked for the revisions %q, want the whole history (--all)", rev)
	}

	wantAll(t, "section 1", section(t, res.report, 1), "Status: 1 finding", second, "`config.txt`", "rule github-pat", "| unknown |")
	wantAll(t, "section 2", section(t, res.report, 2), "Status: 1 finding", second, "`notes.txt`", "| 2 |", "deny-list term #5", "| no |")
	wantAll(t, "the report", res.report, "Date: 2026-01-02", "3 commits", r.git("rev-parse", "HEAD"))
	wantAll(t, "stdout", res.stdout, res.reportPath, "2 findings")
	wantSilent(t, res, nameWord, token())

	if strings.Contains(section(t, res.report, 4), "notes.txt") {
		t.Errorf("section 4 looks at docs/ only")
	}
}

// Acceptance criterion 2: the report has the seven sections, in order, and a
// clean repository exits 0 with every section clean.
func TestCleanRepositoryHasSevenCleanSections(t *testing.T) {
	t.Parallel()

	res := audit(t, cleanRepo(t), standard())
	wantCode(t, res, kit.ExitClean)

	var got []string

	for _, line := range strings.Split(res.report, "\n") {
		if strings.HasPrefix(line, "## ") {
			got = append(got, line)
		}
	}

	want := []string{
		"## 1. Secrets in the history (gitleaks)",
		"## 2. Deny-listed names in the history",
		"## 3. Licence headers",
		"## 4. Deny-listed names under docs/",
		"## 5. Owner identifiers in the history",
		"## 6. Private and hold documents in the history",
		"## 7. Large and binary files in the history",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("sections (-want +got):\n%s", diff)
	}

	for n := 1; n <= 6; n++ {
		wantAll(t, fmt.Sprintf("section %d", n), section(t, res.report, n), "Status: clean")
	}

	wantAll(t, "section 7", section(t, res.report, 7), "Status: 0 files listed")
}

// The names, the owner identifiers and the document classes are looked for in
// blobs, in paths and in commit metadata of the history.
func TestNamesOwnerIdentifiersAndDocumentClasses(t *testing.T) {
	t.Parallel()

	r, second := planted(t, map[string]string{
		"owner.txt":                    "path " + ownerWord + "/src\n",
		"docs/old.md":                  "about " + nameWord + "\n",
		"docs/security/draft-model.md": "held back\n",
		"docs/product/tally.md":        "held back\n",
		"docs/vault/notes/a.md":        "private\n",
		"docs/architecture/ledger.md":  "private\n",
		"clients/" + nameWord + ".txt": "a path that is itself a match\n",
	})
	r.write("docs/guide.md", "# Guide\n\nwritten for "+nameWord+"\n")
	head := r.commit("docs: for " + nameWord)
	res := audit(t, r, standard())

	wantCode(t, res, kit.ExitViolation)
	wantSilent(t, res, nameWord, ownerWord)

	two := section(t, res.report, 2)
	wantAll(t, "section 2", two, "Status: 4 findings", "| "+second+" | `docs/old.md` | 1 | deny-list term #5 | no |",
		"| "+second+" | (path withheld: it matches a list term) | 0 | file name: deny-list term #5",
		"| "+head+" | `docs/guide.md` | 3 | deny-list term #5 | yes |",
		"| "+head+" | (commit metadata) | 5 | deny-list term #5 |")
	wantAll(t, "section 4", section(t, res.report, 4), "Status: 1 finding", "`docs/guide.md` | 3 | deny-list term #5")
	wantAll(t, "section 5", section(t, res.report, 5), "Status: 1 finding", "| "+second+" | `owner.txt` | 1 | owner identifier #1 | no |")
	wantAll(t, "section 6", section(t, res.report, 6), "Status: 4 findings",
		"`docs/security/draft-model.md` | 0 | hold class", "`docs/product/tally.md` | 0 | hold class",
		"`docs/vault/notes/a.md` | 0 | private class", "`docs/architecture/ledger.md` | 0 | private class")
}

// Licence headers: Apache-2.0 on every source file; a missing or another
// identifier is a finding.
func TestLicenceHeaders(t *testing.T) {
	t.Parallel()

	r := cleanRepo(t)
	r.write("pkg/none.go", "package none\n")
	r.write("tools/closed.go", proprietary)
	r.write("integrations/npm/cli/bin/closed.js", "// SPDX-License-Identifier: LicenseRef-Secruna-Commercial\nexport {};\n")
	r.commit("feat: wrong headers")
	res := audit(t, r, standard())

	wantCode(t, res, kit.ExitViolation)
	wantAll(t, "section 3", section(t, res.report, 3), "Status: 3 findings",
		"`pkg/none.go` | 0 | SPDX identifier \"\", want \"Apache-2.0\"",
		"`tools/closed.go` | 0 | SPDX identifier \"LicenseRef-Secruna-Commercial\", want \"Apache-2.0\"",
		"`integrations/npm/cli/bin/closed.js` | 0 | SPDX identifier \"LicenseRef-Secruna-Commercial\", want \"Apache-2.0\"")

	if strings.Contains(section(t, res.report, 3), "main.go") {
		t.Errorf("section 3 lists a file with the right header")
	}
}

// Every file above 1 MiB and every binary file of the history is listed, and
// the list alone does not fail the audit.
func TestLargeAndBinaryFilesAreListed(t *testing.T) {
	t.Parallel()

	r, second := planted(t, map[string]string{
		"big.txt":   strings.Repeat("a line of text\n", 1<<20/15+1),
		"logo.png":  "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
		"exact.txt": strings.Repeat("x", 1<<20),
	})
	res := audit(t, r, standard())

	wantCode(t, res, kit.ExitClean)

	seven := section(t, res.report, 7)
	wantAll(t, "section 7", seven, "Status: 2 files listed", "| "+second+" | `big.txt` | 0 | larger than 1 MiB (1048590 bytes) | no |",
		"| "+second+" | `logo.png` | 0 | binary (16 bytes) | no |")

	if strings.Contains(seven, "exact.txt") || strings.Contains(seven, "main.go") {
		t.Errorf("section 7 lists a text file of at most 1 MiB:\n%s", seven)
	}
}

// The default audits every ref: a match on a branch that is not checked out
// is found. -rev limits the audit to the history of one revision, and a
// value that is an option or names no commit fails closed.
func TestRevisions(t *testing.T) {
	t.Parallel()

	r := cleanRepo(t)
	r.git("checkout", "-q", "-b", "side")
	r.write("side|note`.txt", "about "+nameWord+"\n")
	side := r.commit("feat: on a side branch")
	r.git("checkout", "-q", "main")

	res := audit(t, r, standard())
	wantCode(t, res, kit.ExitViolation)
	// The path is data: what would break the table is replaced.
	wantAll(t, "section 2", section(t, res.report, 2), "| "+side+" | `side?note?.txt` | 1 | deny-list term #5 | no |")

	var rev string

	f := standard()
	f.gotRev = &rev
	res = audit(t, r, f, "-rev", "main")
	wantCode(t, res, kit.ExitClean)
	wantAll(t, "the report", res.report, "Revisions: main, 1 commit,")

	if rev != "main" {
		t.Errorf("gitleaks was asked for the revisions %q, want main", rev)
	}

	for _, bad := range []string{"--output=x", "no-such-branch"} {
		res := audit(t, r, standard(), "-rev", bad)
		wantCode(t, res, kit.ExitCannotRun)
		wantAll(t, "section 2", section(t, res.report, 2), "Status: NOT ASSESSED: the history could not be read: -rev ")
	}

	// An option-like value never reaches git: `git log --output=x` would write the file x.
	if status := r.git("status", "--short"); status != "" {
		t.Errorf("a refused -rev changed the repository: %s", status)
	}
}

// A section that cannot run is "NOT ASSESSED", never clean, and the exit code
// is 2. The other sections still run and the report is still written.
func TestFailsClosed(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change      func(*fakes)
		notAssessed []int
	}{
		"no deny-list":            {func(f *fakes) { f.nameList = "" }, []int{2, 4}},
		"short owner list":        {func(f *fakes) { f.ownerList = "one\ntwo\n" }, []int{5}},
		"empty document list":     {func(f *fakes) { f.docList = ptr("# only a comment\n") }, []int{6}},
		"unknown document class":  {func(f *fakes) { f.docList = ptr("public ledger.md\n") }, []int{6}},
		"document entry no name":  {func(f *fakes) { f.docList = ptr("private\n") }, []int{6}},
		"document entry a path":   {func(f *fakes) { f.docList = ptr("private vault/ledger.md\n") }, []int{6}},
		"gitleaks cannot run":     {func(f *fakes) { f.leaksErr = errors.New("no such file") }, []int{1}},
		"gitleaks report is text": {func(f *fakes) { f.leaks = []byte("leaks found: 0") }, []int{1}},
		"gitleaks report is null": {func(f *fakes) { f.leaks = []byte("null") }, []int{1}},
		"finding without commit":  {func(f *fakes) { f.leaks = []byte(`[{"RuleID":"x","File":"a"}]`) }, []int{1}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := standard()
			test.change(&f)
			res := audit(t, cleanRepo(t), f)

			wantCode(t, res, kit.ExitCannotRun)

			for n := 1; n <= 7; n++ {
				body := section(t, res.report, n)
				failed := strings.Contains(body, "Status: NOT ASSESSED")

				if want := contains(test.notAssessed, n); failed != want {
					t.Errorf("section %d not assessed = %v, want %v:\n%s", n, failed, want, body)
				}
			}
		})
	}

	t.Run("not a repository", func(t *testing.T) {
		t.Parallel()

		res := audit(t, repo{t: t, dir: t.TempDir()}, standard())
		wantCode(t, res, kit.ExitCannotRun)

		if strings.Contains(res.report, "Status: clean") {
			t.Errorf("a directory without history has a clean section:\n%s", res.report)
		}
	})

	t.Run("unknown flag", func(t *testing.T) {
		t.Parallel()
		wantCode(t, audit(t, cleanRepo(t), standard(), "-no-such-flag"), kit.ExitCannotRun)
	})
}

func ptr(s string) *string { return &s }

func contains(list []int, n int) bool {
	for _, item := range list {
		if item == n {
			return true
		}
	}

	return false
}

// Acceptance criterion 4: the report is never written into the repository.
// Without -report it goes to the temporary directory.
func TestReportIsWrittenOutsideTheRepository(t *testing.T) {
	t.Parallel()

	r := cleanRepo(t)

	inside := filepath.Join(r.dir, "docs", "report.md")
	res := auditArgs(t, standard(), inside, "-root", r.dir, "-report", inside)
	wantCode(t, res, kit.ExitCannotRun)
	wantAll(t, "stderr", res.stderr, "inside the repository")

	if status := r.git("status", "--short"); status != "" {
		t.Errorf("the refused run changed the repository: %s", status)
	}

	f := standard()
	d := f.deps(t)

	// Another user of a shared temporary directory plants the old fixed name
	// as a link: the default report is a new file and never follows it.
	victim := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(victim, filepath.Join(d.tempDir(), "secruna-prepublic-report.md")); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	if code := run(context.Background(), []string{"-root", r.dir}, &stdout, &stderr, d); code != kit.ExitClean {
		t.Fatalf("exit code = %d, want 0: %s", code, stderr.String())
	}

	_, path, _ := strings.Cut(stdout.String(), "report: ")
	path = strings.TrimSpace(path)

	if filepath.Dir(path) != d.tempDir() || !strings.HasPrefix(filepath.Base(path), "secruna-prepublic-report-") {
		t.Fatalf("report path = %q, want a new file in %s", path, d.tempDir())
	}

	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("no regular report at the default place: %v", err)
	}

	if info.Mode().Perm() != 0o600 {
		t.Errorf("report mode = %v, want 0600", info.Mode().Perm())
	}

	if kept, _ := os.ReadFile(victim); string(kept) != "keep" {
		t.Error("the report was written through a planted link")
	}

	// An explicit -report that is a link is refused as well.
	link := filepath.Join(t.TempDir(), "report.md")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}

	wantCode(t, auditArgs(t, f, link, "-root", r.dir, "-report", link), kit.ExitCannotRun)

	if kept, _ := os.ReadFile(victim); string(kept) != "keep" {
		t.Error("the report was written through an explicit link")
	}
}

// Acceptance criterion 3, without `make check` itself: --squash-tree writes a
// repository with one commit and the tree of HEAD, without the history, and
// runs the check in it. A failing check fails the run.
func TestSquashTree(t *testing.T) {
	t.Parallel()

	r, second := planted(t, map[string]string{"notes.txt": "contact: " + nameWord + "\n"})

	var checked string

	f := standard()
	f.checked = &checked
	dir := filepath.Join(t.TempDir(), "public")
	res := audit(t, r, f, "--squash-tree", dir)

	// The history still holds the word: the audit of the source fails.
	wantCode(t, res, kit.ExitViolation)

	squashed := repo{t: t, dir: dir}
	if got, want := squashed.git("rev-parse", "HEAD^{tree}"), r.git("rev-parse", "HEAD^{tree}"); got != want {
		t.Errorf("squashed tree = %s, want the tree of HEAD %s", got, want)
	}

	if count := squashed.git("rev-list", "--all", "--count"); count != "1" {
		t.Errorf("the squashed repository has %s commits, want 1", count)
	}

	if objects := squashed.git("rev-list", "--all", "--objects"); strings.Contains(objects, "notes.txt") || strings.Contains(objects, second) {
		t.Errorf("the squashed repository holds the history:\n%s", objects)
	}

	if status := squashed.git("status", "--short"); status != "" {
		t.Errorf("the squashed tree is not clean: %s", status)
	}

	if checked != dir {
		t.Errorf("the check ran in %q, want %q", checked, dir)
	}

	wantAll(t, "stdout", res.stdout, "squashed tree", "make check passed")

	// The squashed repository itself is clean: the remedy works.
	wantCode(t, audit(t, squashed, standard()), kit.ExitClean)

	t.Run("failing check", func(t *testing.T) {
		t.Parallel()

		f := standard()
		f.checkErr = errors.New("exit status 2")
		res := audit(t, cleanRepo(t), f, "--squash-tree", filepath.Join(t.TempDir(), "public"))
		wantCode(t, res, kit.ExitViolation)
		wantAll(t, "stderr", res.stderr, "make check failed")
	})

	t.Run("refused places", func(t *testing.T) {
		t.Parallel()

		r := cleanRepo(t)
		full := t.TempDir()

		if err := os.WriteFile(filepath.Join(full, "keep.txt"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}

		for _, dir := range []string{filepath.Join(r.dir, "public"), full} {
			wantCode(t, audit(t, r, standard(), "--squash-tree", dir), kit.ExitCannotRun)
		}

		if status := r.git("status", "--short"); status != "" {
			t.Errorf("the refused run changed the repository: %s", status)
		}
	})
}

// These fixtures exercise the production subprocesses, not injected results.
func TestGitleaksBinaryHistory(t *testing.T) {
	t.Parallel()
	binary, err := filepath.Abs("../../../bin/gitleaks")
	if err != nil {
		t.Fatal(err)
	}
	for _, replaced := range []bool{false, true} {
		t.Run(fmt.Sprint(replaced), func(t *testing.T) {
			r, second := planted(t, map[string]string{"config.txt": "token = " + token(), "notes.txt": nameWord})
			// The finding is reachable only through another branch.
			r.git("branch", "side")
			r.git("reset", "--hard", "HEAD~2")
			if replaced {
				r.git("replace", second, "HEAD")
			}
			data, err := gitleaksBinary(binary)(context.Background(), r.dir, allRevisions)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), token()) {
				t.Fatal("gitleaks report was not redacted")
			}
			if !bytes.Contains(data, []byte(second)) || !bytes.Contains(data, []byte("config.txt")) {
				t.Fatal("gitleaks missed the history-only fixture")
			}
			f := standard()
			f.leaks = data
			res := audit(t, r, f)
			wantCode(t, res, kit.ExitViolation)
			wantAll(t, "secrets", section(t, res.report, 1), second, "`config.txt`")
			wantAll(t, "names", section(t, res.report, 2), second, "`notes.txt`")
			wantSilent(t, res, token(), nameWord)
		})
	}
	if _, err := gitleaksBinary(binary)(context.Background(), t.TempDir(), allRevisions); err == nil {
		t.Fatal("gitleaks accepted a non-repository")
	}
}

func TestSecretSurvivesBlobEdit(t *testing.T) {
	t.Parallel()
	r := cleanRepo(t)
	r.write("config.txt", "token = "+token())
	added := r.commit("feat: add fixture")
	r.write("config.txt", "token = "+token()+"\n# other edit\n")
	r.commit("fix: edit fixture")
	f := standard()
	f.leaks = leak(added, "config.txt")
	res := audit(t, r, f)
	wantCode(t, res, kit.ExitViolation)
	wantAll(t, "secrets", section(t, res.report, 1), "| unknown |")
	if strings.Contains(section(t, res.report, 1), "| no |") {
		t.Fatal("a changed blob cannot prove the secret absent from HEAD")
	}
}

func TestCommittedTreeChecksIgnoreLocalChanges(t *testing.T) {
	t.Parallel()
	for _, remove := range []bool{false, true} {
		t.Run(fmt.Sprint(remove), func(t *testing.T) {
			r := cleanRepo(t)
			r.write("main.go", "package x\n")
			r.write("docs/guide.md", nameWord)
			head := r.commit("feat: invalid committed files")
			r.write("main.go", apache)
			r.write("docs/guide.md", "fixed locally")
			if remove {
				for _, file := range []string{"main.go", "docs/guide.md"} {
					if err := os.Remove(filepath.Join(r.dir, file)); err != nil {
						t.Fatal(err)
					}
				}
			}
			res := audit(t, r, standard())
			wantCode(t, res, kit.ExitViolation)
			for _, n := range []int{3, 4} {
				wantAll(t, "committed files", section(t, res.report, n), "Status: 1 finding", head)
			}
		})
	}
}

func TestIncompleteHistoryIsRefused(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"shallow", "graft"} {
		t.Run(kind, func(t *testing.T) {
			r := cleanRepo(t)
			file := ".git/shallow"
			if kind == "graft" {
				file = ".git/info/grafts"
			}
			r.write(file, r.git("rev-parse", "HEAD")+"\n")
			res := audit(t, r, standard())
			wantCode(t, res, kit.ExitCannotRun)
			if strings.Contains(res.report, "Status: clean") {
				t.Fatal("incomplete history reported clean")
			}
		})
	}
}

func TestMakeCheckOnSquashedFixture(t *testing.T) {
	t.Parallel()
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			r := cleanRepo(t)
			// There is deliberately no web-install target in this repository.
			r.write(".gitignore", "bin/\n.cache/\nchecked\n")
			r.write("Makefile", "check:\n\t@test -f bin/marker -a -f .cache/go-mod/marker -a -f .cache/go-build/marker\n\t@touch checked\n")
			if fail {
				r.write("Makefile", "check:\n\t@exit 1\n")
			}
			r.commit("build: fixture gate")
			for _, name := range []string{"bin", ".cache/go-mod", ".cache/go-build"} {
				r.write(name+"/marker", "fixture")
			}
			dir := filepath.Join(t.TempDir(), "public")
			d := standard().deps(t)
			d.check = nil
			var out, stderr bytes.Buffer
			code := run(context.Background(), []string{"-root", r.dir, "--squash-tree", dir}, &out, &stderr, d)
			if fail {
				if code != kit.ExitViolation {
					t.Fatalf("failed make check: exit %d", code)
				}
				wantAll(t, "stderr", stderr.String(), "make check failed")
				return
			}
			if code != kit.ExitClean {
				t.Fatalf("exit %d: %s", code, stderr.String())
			}
			if _, err := os.Stat(filepath.Join(dir, "checked")); err != nil {
				t.Fatal("make check did not run in the squashed tree")
			}
			for _, name := range []string{"bin", ".cache/go-mod", ".cache/go-build"} {
				got, err := os.Readlink(filepath.Join(dir, name))
				if err != nil || got != filepath.Join(r.git("rev-parse", "--show-toplevel"), name) {
					t.Fatalf("wrong cache link: %s", name)
				}
			}
		})
	}
}

func TestMakeCheckRefusesLinkConflict(t *testing.T) {
	t.Parallel()
	source, dir := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(source, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	(repo{t: t, dir: dir}).write("Makefile", "check:\n\t@true\n")
	if err := os.Mkdir(filepath.Join(dir, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := makeCheck(context.Background(), source, dir, io.Discard); err == nil {
		t.Fatal("an unusable tool link was accepted")
	}
}

func TestMakeCheckMissingToolsAndOptionalCaches(t *testing.T) {
	t.Parallel()

	t.Run("missing source bin fails closed", func(t *testing.T) {
		t.Parallel()
		source, dir := t.TempDir(), t.TempDir()
		(repo{t: t, dir: dir}).write("Makefile", "check:\n\t@touch ran\n")
		if err := makeCheck(context.Background(), source, dir, io.Discard); err == nil {
			t.Fatal("missing source bin was accepted")
		}
		if _, err := os.Stat(filepath.Join(dir, "ran")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("make check ran without source bin (stat err: %v)", err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "bin")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("dangling bin link left behind (lstat err: %v)", err)
		}
	})

	t.Run("missing optional caches leave no dangling symlinks", func(t *testing.T) {
		t.Parallel()
		source, dir := t.TempDir(), t.TempDir()
		(repo{t: t, dir: source}).write("bin/marker", "fixture")
		(repo{t: t, dir: dir}).write("Makefile", "check:\n\t@test -f bin/marker\n\t@test ! -L .cache/go-mod\n\t@test ! -L .cache/go-build\n\t@mkdir -p .cache/go-build\n\t@touch checked\n")
		if err := makeCheck(context.Background(), source, dir, io.Discard); err != nil {
			t.Fatalf("makeCheck without optional caches failed: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, "checked")); err != nil {
			t.Fatalf("make check did not complete: %v", err)
		}
	})
}

func TestMakeCheckIsolatesEnvironment(t *testing.T) {
	r := cleanRepo(t)
	r.write(".gitignore", "bin/\n.cache/\n")
	r.write("Makefile", "check:\n\t@test -z \"$$GIT_DIR\" -a -z \"$$GIT_WORK_TREE\" -a -z \"$$BIN\" -a -z \"$$DEPS_BASE\" -a -z \"$$GOLANGCI_LINT_CACHE\"\n\t@case \"$$MAKEFLAGS\" in *-k*) exit 1 ;; esac\n\t@test \"$$(git rev-list --count HEAD)\" = \"1\"\n\t@echo squashed-check-ok\n")
	r.commit("build: fixture env gate")
	r.write("bin/marker", "fixture")

	other := cleanRepo(t)
	t.Setenv("GIT_DIR", filepath.Join(other.dir, ".git"))
	t.Setenv("GIT_WORK_TREE", other.dir)
	t.Setenv("BIN", "/no/such/bin")
	t.Setenv("DEPS_BASE", "deadbeef")
	t.Setenv("GOLANGCI_LINT_CACHE", "/no/such/cache")
	t.Setenv("MAKEFLAGS", "-k")

	dir := filepath.Join(t.TempDir(), "public")
	d := standard().deps(t)
	d.check = nil

	var out, stderr bytes.Buffer
	code := run(context.Background(), []string{"-root", r.dir, "--squash-tree", dir}, &out, &stderr, d)
	if code != kit.ExitClean {
		t.Fatalf("exit %d, want 0\nstdout: %s\nstderr: %s", code, out.String(), stderr.String())
	}
	wantAll(t, "stdout", out.String(), "squashed-check-ok", "make check passed")
}

func TestAuditIgnoresAmbientGitOverrides(t *testing.T) {
	r, added := planted(t, map[string]string{"notes.txt": nameWord})
	other := cleanRepo(t)
	t.Setenv("GIT_DIR", filepath.Join(other.dir, ".git"))
	t.Setenv("GIT_WORK_TREE", other.dir)
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "log.showSignature")
	t.Setenv("GIT_CONFIG_VALUE_0", "true")
	res := audit(t, r, standard())
	wantCode(t, res, kit.ExitViolation)
	wantAll(t, "names", section(t, res.report, 2), added, "`notes.txt`")
}

// The history scan applies no suppression of the work tree: neither an
// allow-list of .gitleaks.toml nor a .gitleaksignore nor an inline allow
// comment hides a secret of the history, and section 1 says what it scanned.
func TestGitleaksIgnoresWorkTreeSuppressions(t *testing.T) {
	t.Parallel()

	// Relative, as the default of -gitleaks: gitleaks runs in another directory.
	binary := filepath.FromSlash("../../../bin/gitleaks")

	r, second := planted(t, map[string]string{"config.txt": "token = " + token() + " # gitleaks:allow\n"})
	r.write(".gitleaks.toml", "[extend]\nuseDefault = true\n\n[[allowlists]]\npaths = ['''^config\\.txt$''']\n")
	r.write(".gitleaksignore", second+":config.txt:github-pat:1\n")

	data, err := gitleaksBinary(binary)(context.Background(), r.dir, allRevisions)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Contains(data, []byte(second)) || !bytes.Contains(data, []byte("config.txt")) {
		t.Fatalf("a suppression of the work tree hid the history finding: %s", data)
	}

	f := standard()
	f.leaks = data
	res := audit(t, r, f)
	wantCode(t, res, kit.ExitViolation)
	wantAll(t, "section 1", section(t, res.report, 1), second, "`config.txt`",
		"built-in default rules", "no allow-list", "no .gitleaksignore", "inline gitleaks:allow comments ignored",
		"binary blobs are not scanned by gitleaks", "tag messages")
	wantSilent(t, res, token())
}

// A document of the private or hold class of the supplied list is found by
// its file name (any case) or its directory below any directory.
func TestDocumentClassesAtAnyPath(t *testing.T) {
	t.Parallel()

	r, second := planted(t, map[string]string{
		"store/LEDGER.md":           "private\n",
		"notes/Ledger.md":           "private\n",
		"notes/tally.md":            "held back\n",
		"archive/vault/notes/r1.md": "private\n",
		"internal/notes/run.go":     apache,
		"internal/vault/run.go":     apache,
	})
	res := audit(t, r, standard())

	wantCode(t, res, kit.ExitViolation)

	six := section(t, res.report, 6)
	wantAll(t, "section 6", six, "Status: 4 findings",
		"| "+second+" | `store/LEDGER.md` | 0 | private class |", "| "+second+" | `notes/Ledger.md` | 0 | private class |",
		"| "+second+" | `notes/tally.md` | 0 | hold class |", "| "+second+" | `archive/vault/notes/r1.md` | 0 | private class |")

	for _, other := range []string{"internal/notes/run.go", "internal/vault/run.go"} {
		if strings.Contains(six, other) {
			t.Errorf("section 6 lists %s, which matches no entry:\n%s", other, six)
		}
	}
}

// NFR-0.8: with the environment variables unset and no list file in the home
// directory, the sections that need a list are not assessed, never clean.
func TestListsAbsentFromDiskFailClosed(t *testing.T) {
	t.Parallel()

	r, _ := planted(t, map[string]string{"notes.txt": nameWord + " " + ownerWord + "\n"})
	d := standard().deps(t)
	home := t.TempDir()
	d.lists = names.Env{
		LookupEnv: func(string) (string, bool) { return "", false },
		HomeDir:   func() (string, error) { return home, nil },
	}

	var stdout, stderr bytes.Buffer

	path := filepath.Join(t.TempDir(), "report.md")
	code := run(context.Background(), []string{"-root", r.dir, "-report", path}, &stdout, &stderr, d)
	res := result{code: code, stdout: stdout.String(), stderr: stderr.String()}

	if content, err := os.ReadFile(path); err == nil {
		res.report = string(content)
	}

	wantCode(t, res, kit.ExitCannotRun)

	for _, n := range []int{2, 4, 5, 6} {
		wantAll(t, fmt.Sprintf("section %d", n), section(t, res.report, n), "Status: NOT ASSESSED", "list missing")
	}

	wantSilent(t, res, home)
}

// The report states the commit range as its two ends: the commits without a
// parent and the commits that no audited commit has as a parent. A merged
// branch is no end of its own, and an unmerged or unrelated branch is one.
func TestReportStatesTheCommitRange(t *testing.T) {
	t.Parallel()

	r := cleanRepo(t)
	first := r.git("rev-parse", "HEAD")
	r.git("checkout", "-q", "-b", "merged")
	r.commit("feat: merged later")
	r.git("checkout", "-q", "main")
	r.commit("feat: on main")
	r.git("merge", "-q", "--no-ff", "-m", "chore: merge", "merged")
	head := r.git("rev-parse", "HEAD")
	r.git("checkout", "-q", "-b", "side", first)
	side := r.commit("feat: never merged")
	r.git("checkout", "-q", "--orphan", "unrelated")
	unrelated := r.commit("feat: another root")
	r.git("checkout", "-q", "main")

	ends := func(title string, hashes ...string) string {
		slices.Sort(hashes)

		return fmt.Sprintf("\n- %s (%d): %s\n", title, len(hashes), strings.Join(hashes, ", "))
	}

	res := audit(t, r, standard())
	wantCode(t, res, kit.ExitClean)
	wantAll(t, "the report", res.report, "Revisions: --all, 6 commits,",
		ends("Roots", first, unrelated), ends("Tips", head, side, unrelated), "\n- HEAD: "+head+"\n")

	res = audit(t, r, standard(), "-rev", "main")
	wantCode(t, res, kit.ExitClean)
	wantAll(t, "the report of one revision", res.report, "Revisions: main, 4 commits,", ends("Roots", first), ends("Tips", head))
}

// Section 5 and the check `ownerids` find the same entries at the same places
// of the same files, whatever the kind of entry and of content.
func TestOwnerIdentifiersAgreeWithTheOwnerIDsCheck(t *testing.T) {
	t.Parallel()

	r := cleanRepo(t)
	r.write("list/plain.txt", "one\nat "+strings.ToUpper(ownerWord)+"/src\n")
	r.write("list/split.txt", "plugh-pro_ject and xyzzy.tool\n")
	r.write("list/binary.bin", "\x00\x01\n\xff"+ownerWord+"\x00\n")
	r.write("list/short.txt", "qx7\naqx7b\n")
	r.write("list/pattern.txt", "id 12-34\nid 1234\n")
	r.write("list/none.txt", "0000 and quux holdings of nobody\n")

	if err := os.Symlink(ownerWord+"/target", filepath.Join(r.dir, "list", "link")); err != nil {
		t.Fatal(err)
	}

	r.commit("feat: owner identifiers")

	f := standard()
	f.ownerList = ownerList + "qx7\nre:id [0-9]{2}-[0-9]{2}\n"

	var stdout, stderr bytes.Buffer
	if code := ownerids.Main(context.Background(), []string{"-root", r.dir}, &stdout, &stderr, f.deps(t).lists); code != kit.ExitViolation {
		t.Fatalf("ownerids: exit code = %d, want %d: %s", code, kit.ExitViolation, stderr.String())
	}

	var want, got []string

	for _, line := range strings.Split(stdout.String(), "\n") {
		if strings.Contains(line, ": owner identifier #") {
			want = append(want, line)
		}
	}

	for _, row := range strings.Split(section(t, audit(t, r, f).report, 5), "\n") {
		if cells := strings.Split(row, " | "); len(cells) == 5 && strings.HasPrefix(cells[3], "owner identifier #") {
			got = append(got, strings.Trim(cells[1], "`")+":"+cells[2]+": "+cells[3])
		}
	}

	slices.Sort(want)
	slices.Sort(got)

	if len(want) != 8 {
		t.Errorf("the check found %d places, want 8:\n%s", len(want), stdout.String())
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("places (-ownerids +audit):\n%s", diff)
	}
}

// A list that the check `ownerids` refuses leaves section 5 not assessed, and
// the audit takes the list from the same source.
func TestOwnerIdentifierListIsLoadedAsTheOwnerIDsCheckLoadsIt(t *testing.T) {
	t.Parallel()

	r := cleanRepo(t)
	r.write("owner.txt", ownerWord+"\n")
	r.commit("feat: an owner identifier")

	other := "entry-one\nentry-two\nentry-three\nentry-four\nentry-five\n"

	for name, test := range map[string]struct {
		env              *string
		home, file       string
		wantCode         int
		wantSectionStart string
	}{
		"variable before home file": {env: ptr(ownerList), home: other, wantCode: kit.ExitViolation, wantSectionStart: "Status: 1 finding"},
		"flag before variable":      {env: ptr(ownerList), file: other, wantCode: kit.ExitClean, wantSectionStart: "Status: clean"},
		"home file":                 {home: ownerList, wantCode: kit.ExitViolation, wantSectionStart: "Status: 1 finding"},
		"empty variable":            {env: ptr(""), home: ownerList, wantCode: kit.ExitCannotRun, wantSectionStart: "Status: NOT ASSESSED"},
		"short list":                {env: ptr("a\nb\nc\nd\n"), wantCode: kit.ExitCannotRun, wantSectionStart: "Status: NOT ASSESSED"},
		"invalid expression":        {env: ptr(ownerList + "re:(\n"), wantCode: kit.ExitCannotRun, wantSectionStart: "Status: NOT ASSESSED"},
		"no list":                   {wantCode: kit.ExitCannotRun, wantSectionStart: "Status: NOT ASSESSED"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			d := standard().deps(t)
			home := repo{t: t, dir: t.TempDir()}
			lookup := d.lists.LookupEnv
			d.lists.HomeDir = func() (string, error) { return home.dir, nil }
			d.lists.LookupEnv = func(key string) (string, bool) {
				switch {
				case key != ownerids.EnvList:
					return lookup(key)
				case test.env == nil:
					return "", false
				default:
					return *test.env, true
				}
			}

			if test.home != "" {
				home.write(ownerids.DefaultListPath, test.home)
			}

			path := filepath.Join(t.TempDir(), "report.md")
			auditFlags := []string{"-root", r.dir, "-report", path}
			checkFlags := []string{"-root", r.dir}

			if test.file != "" {
				home.write("given.txt", test.file)
				given := filepath.Join(home.dir, "given.txt")
				auditFlags = append(auditFlags, "-ownerids-list", given)
				checkFlags = append(checkFlags, "-list", given)
			}

			if code := ownerids.Main(context.Background(), checkFlags, io.Discard, io.Discard, d.lists); code != test.wantCode {
				t.Errorf("ownerids: exit code = %d, want %d", code, test.wantCode)
			}

			if code := run(context.Background(), auditFlags, io.Discard, io.Discard, d); code != test.wantCode {
				t.Errorf("audit: exit code = %d, want %d", code, test.wantCode)
			}

			report, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			wantAll(t, "section 5", section(t, string(report), 5), test.wantSectionStart)
		})
	}
}

// Ref names and annotated tags are published with the refs: they are scanned
// for both lists. A submodule entry is listed, because its content is in
// another repository.
func TestRefNamesTagsAndSubmodules(t *testing.T) {
	t.Parallel()

	r := cleanRepo(t)
	r.git("tag", "-a", "v1", "-m", "release for "+nameWord)
	tag := r.git("rev-parse", "refs/tags/v1")
	first := r.git("rev-parse", "HEAD")
	r.git("branch", "wip/plughproject")
	r.git("update-index", "--add", "--cacheinfo", "160000,"+first+",vendor/sub")
	// Committed from the index as it is: `add -A` would drop the gitlink.
	r.git("commit", "-q", "-m", "feat: add a submodule")
	sub := r.git("rev-parse", "HEAD")

	res := audit(t, r, standard())
	wantCode(t, res, kit.ExitViolation)
	wantSilent(t, res, nameWord, "plughproject")
	wantAll(t, "section 2", section(t, res.report, 2), "Status: 1 finding",
		"| "+tag+" | ref `refs/tags/v1` | 3 | deny-list term #5 | n/a |")
	wantAll(t, "section 5", section(t, res.report, 5), "Status: 1 finding",
		"| "+first+" | ref (path withheld: it matches a list term) | 1 | owner identifier #2 | n/a |")
	wantAll(t, "section 7", section(t, res.report, 7),
		"| "+sub+" | `vendor/sub` | 0 | submodule: a commit of another repository, its content is not scanned | yes |")

	// One revision: the refs are not part of what is audited.
	wantCode(t, audit(t, r, standard(), "-rev", "main"), kit.ExitClean)
}

// The report and the squashed tree are refused in any work tree of the
// repository, also under a spelling that the file system takes as the same
// directory (letter case on a case-insensitive volume).
func TestPlacesAreComparedByFileIdentity(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	r := repo{t: t, dir: filepath.Join(base, "Repo")}

	if err := os.Mkdir(r.dir, 0o700); err != nil {
		t.Fatal(err)
	}

	r.git("init", "-q", "-b", "main")
	r.write("main.go", apache)
	r.write("docs/guide.md", "# Guide\n")
	r.commit("feat: first")

	variant := filepath.Join(base, "rEPO", "report.md")
	// On a case-insensitive file system the variant names the repository
	// itself; on a case-sensitive one it is a separate, existing directory.
	err := os.Mkdir(filepath.Dir(variant), 0o700)
	if err != nil && !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}

	sameDir := err != nil

	want := kit.ExitClean
	if sameDir {
		want = kit.ExitCannotRun
	}

	wantCode(t, auditArgs(t, standard(), variant, "-root", r.dir, "-report", variant), want)

	linked := filepath.Join(t.TempDir(), "linked")
	r.git("worktree", "add", "-q", linked)

	for _, test := range []struct{ root, place string }{
		{linked, filepath.Join(r.dir, "report.md")},
		{r.dir, filepath.Join(linked, "report.md")},
	} {
		res := auditArgs(t, standard(), test.place, "-root", test.root, "-report", test.place)
		wantCode(t, res, kit.ExitCannotRun)
		wantAll(t, "stderr", res.stderr, "inside the repository")

		if _, err := os.Lstat(test.place); err == nil {
			t.Errorf("the report was written into a work tree of the repository")
		}
	}

	wantCode(t, audit(t, repo{t: t, dir: linked}, standard(), "--squash-tree", filepath.Join(r.dir, "public")), kit.ExitCannotRun)
}
