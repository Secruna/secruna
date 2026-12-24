// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package layout_test

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/secruna/secruna/tools/repo-checks/layout"
)

func TestManifestListsTheDocumentedLayout(t *testing.T) {
	t.Parallel()

	dirs := layout.Manifest()

	for _, want := range []string{"cmd/secruna", "pkg/canon", "internal/guard/hook", "tools/repo-checks", "testdata/conformance"} {
		if !slices.Contains(dirs, want) {
			t.Errorf("manifest lacks %q", want)
		}
	}

	if !slices.IsSorted(dirs) {
		t.Error("manifest is not sorted")
	}
}

func TestCheckAcceptsACompleteTree(t *testing.T) {
	t.Parallel()

	files := []string{
		"pkg/canon/README.md", "pkg/canon/doc.go", "pkg/canon/canon.go", "pkg/canon/canon_test.go",
		"rules/README.md",
		"internal/api/gen/server.gen.go",
		"pkg/canon/testdata/sample.go",
	}

	if problems := layout.Check([]string{"pkg/canon", "rules"}, files); len(problems) != 0 {
		t.Fatalf("problems = %q, want none", problems)
	}
}

func TestCheckReportsEachKindOfProblem(t *testing.T) {
	t.Parallel()

	files := []string{
		"pkg/canon/canon.go",
		"pkg/chain/doc.go", "pkg/chain/chain.go", "pkg/chain/README.md",
	}

	got := layout.Check([]string{"pkg/canon", "pkg/chain", "schemas"}, files)
	want := []string{
		"pkg/canon: Go package without a test",
		"pkg/canon: Go package without doc.go",
		"pkg/canon: required by the layout manifest, but it has no README.md",
		"pkg/chain: Go package without a test",
		"schemas: required by the layout manifest, but it has no README.md",
	}

	if !slices.Equal(got, want) {
		t.Fatalf("problems =\n%q\nwant\n%q", got, want)
	}
}

// Licence rows as READMEs write them, one per form in use, and the row of a
// proprietary directory, which no path of this repository may carry.
const (
	rowRootModule  = "| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |"
	rowApache      = "| Licence | Apache-2.0 |"
	rowProprietary = "| Licence | **Proprietary, source-available** ([`LICENSE`](LICENSE)). The Apache License of the repository root does not apply here |"
	rowNoLicence   = "| Licence | to be decided |"
	rowOtherHeader = "| First release | Scan v0.1 (S1) |"
)

func readme(rows ...string) *fstest.MapFile {
	text := "# `dir`\n\nResponsibility.\n\n| | |\n|---|---|\n" + strings.Join(rows, "\n") + "\n"

	return &fstest.MapFile{Data: []byte(text)}
}

func TestCheckLicencesAcceptsEveryRowForm(t *testing.T) {
	t.Parallel()

	fsys := fstest.MapFS{
		"pkg/canon/README.md":           readme(rowRootModule, rowOtherHeader),
		"rules/README.md":               readme(rowApache),
		"integrations/README.md":        readme(rowApache),
		"integrations/docker/README.md": readme("| Licence | Apache-2.0; not proprietary |"),
	}

	dirs := []string{"integrations", "integrations/docker", "pkg/canon", "rules"}

	if problems := layout.CheckLicences(dirs, fsys); len(problems) != 0 {
		t.Fatalf("problems = %q, want none", problems)
	}
}

// TestCheckLicencesNegativeControls is the test of the test: one deliberately
// broken README per path group, with the row wrong and with the row missing.
// Each must be reported with the directory and the licence the directory must
// carry.
func TestCheckLicencesNegativeControls(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		dir  string
		row  string
		want string
	}{
		{"root module, proprietary row", "pkg/canon", rowProprietary, "pkg/canon: README.md licence row does not name Apache-2.0, the licence of this path (ADR 0010)"},
		{"root module, no row", "pkg/canon", rowOtherHeader, "pkg/canon: README.md has no licence row; expected Apache-2.0 (ADR 0010)"},
		{"integrations, proprietary row", "integrations/docker", rowProprietary, "integrations/docker: README.md licence row does not name Apache-2.0, the licence of this path (ADR 0010)"},
		{"integrations, no row", "integrations/docker", rowOtherHeader, "integrations/docker: README.md has no licence row; expected Apache-2.0 (ADR 0010)"},
		{"tools, proprietary row", "tools/repo-checks", rowProprietary, "tools/repo-checks: README.md licence row does not name Apache-2.0, the licence of this path (ADR 0010)"},
		{"tools, no row", "tools/repo-checks", rowOtherHeader, "tools/repo-checks: README.md has no licence row; expected Apache-2.0 (ADR 0010)"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fsys := fstest.MapFS{tt.dir + "/README.md": readme(tt.row)}

			if got := layout.CheckLicences([]string{tt.dir}, fsys); !slices.Equal(got, []string{tt.want}) {
				t.Errorf("problems =\n%q\nwant\n%q", got, []string{tt.want})
			}
		})
	}
}

// TestCheckLicencesNegatedOrQualifiedRows is the second test of the licence
// row check: every wrong row here also contains
// the token of the expected licence, negated, qualified or beside the other
// licence. A classifier that only looks for the token passes some of them;
// the check must reject each.
func TestCheckLicencesNegatedOrQualifiedRows(t *testing.T) {
	t.Parallel()

	const (
		notApache   = " does not name Apache-2.0, the licence of this path (ADR 0010)"
		apacheDir   = "integrations/docker"
		rootDir     = "pkg/canon"
		rowProblem  = ": README.md licence row"
		bothClasses = "| Licence | Apache-2.0 or proprietary, to be decided |"
	)

	tests := []struct {
		name, dir, row, want string
	}{
		{"integrations, not Apache-2.0", apacheDir, "| Licence | Commercial, source-available; not Apache-2.0 |", apacheDir + rowProblem + notApache},
		{"integrations, non-Apache", apacheDir, "| Licence | Non-Apache-2.0 |", apacheDir + rowProblem + notApache},
		{"integrations, both named in one clause", apacheDir, "| Licence | Apache-2.0 and proprietary |", apacheDir + rowProblem + notApache},
		{"integrations, both named without a separator", apacheDir, "| Licence | proprietary Apache-2.0 |", apacheDir + rowProblem + notApache},
		{"root module, Apache-2.0 does not apply", rootDir, "| Module and licence | `github.com/secruna/secruna` — Apache-2.0 does not apply |", rootDir + rowProblem + notApache},
		{"root module, both classes", rootDir, bothClasses, rootDir + rowProblem + notApache},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fsys := fstest.MapFS{tt.dir + "/README.md": readme(tt.row)}

			if got := layout.CheckLicences([]string{tt.dir}, fsys); !slices.Equal(got, []string{tt.want}) {
				t.Errorf("problems =\n%q\nwant\n%q", got, []string{tt.want})
			}
		})
	}
}

// TestCheckLicencesFailsClosed covers the inputs that are neither right nor
// plainly wrong: they are problems, never a pass.
func TestCheckLicencesFailsClosed(t *testing.T) {
	t.Parallel()

	tooLarge := &fstest.MapFile{Data: append([]byte(rowApache+"\n"), bytes.Repeat([]byte("x"), 1<<20)...)}

	tests := []struct {
		name string
		dir  string
		file *fstest.MapFile
		want string
	}{
		{"row names no known licence", "pkg/canon", readme(rowNoLicence), "pkg/canon: README.md licence row does not name Apache-2.0, the licence of this path (ADR 0010)"},
		{"row misspells the identifier", "pkg/canon", readme("| Licence | apache-2.0 |"), "pkg/canon: README.md licence row does not name Apache-2.0, the licence of this path (ADR 0010)"},
		{"two licence rows", "pkg/canon", readme(rowRootModule, rowApache), "pkg/canon: README.md has more than one licence row; expected one naming Apache-2.0 (ADR 0010)"},
		{"README missing", "pkg/policy", nil, "pkg/policy: README.md cannot be read; expected a licence row naming Apache-2.0 (ADR 0010)"},
		{"README too large", "pkg/canon", tooLarge, "pkg/canon: README.md is larger than 65536 bytes; expected a licence row naming Apache-2.0 (ADR 0010)"},
		{"directory outside every licence class", "newtop/thing", readme(rowApache), "newtop/thing: no licence is assigned to this path in the layout check (ADR 0010)"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fsys := fstest.MapFS{}
			if tt.file != nil {
				fsys[tt.dir+"/README.md"] = tt.file
			}

			if got := layout.CheckLicences([]string{tt.dir}, fsys); !slices.Equal(got, []string{tt.want}) {
				t.Errorf("problems =\n%q\nwant\n%q", got, []string{tt.want})
			}
		})
	}
}

// TestCheckLicencesHiddenRows holds the negative controls for a row that a
// reader of the README does not see as a table row: inside a code fence, an
// indented code block or an HTML comment, or behind a symbolic link. Each must
// be a problem.
func TestCheckLicencesHiddenRows(t *testing.T) {
	t.Parallel()

	const (
		noRowTool = "tools/repo-checks: README.md has no licence row; expected Apache-2.0 (ADR 0010)"
		noRowRoot = "pkg/canon: README.md has no licence row; expected Apache-2.0 (ADR 0010)"
		fenced    = "# `dir`\n\nExample:\n\n```markdown\n| | |\n|---|---|\n%s\n```\n"
		tilde     = "# `dir`\n\n~~~\n| | |\n|---|---|\n%s\n~~~\n"
	)

	tests := []struct {
		name, dir string
		file      *fstest.MapFile
		want      string
	}{
		{"tools, row only in a backtick fence", "tools/repo-checks", &fstest.MapFile{Data: []byte(strings.Replace(fenced, "%s", rowApache, 1))}, noRowTool},
		{"root module, row only in a tilde fence", "pkg/canon", &fstest.MapFile{Data: []byte(strings.Replace(tilde, "%s", rowApache, 1))}, noRowRoot},
		{"a fence line with an info string does not close the fence", "pkg/canon", &fstest.MapFile{Data: []byte("# `dir`\n\n```\n```markdown\n" + rowApache + "\n```\n")}, noRowRoot},
		{"a shorter fence does not close a longer one", "pkg/canon", &fstest.MapFile{Data: []byte("# `dir`\n\n````\n```\n" + rowApache + "\n````\n")}, noRowRoot},
		{"an indented marker does not close a fence", "pkg/canon", &fstest.MapFile{Data: []byte("# `dir`\n\n```\n    ```\n" + rowApache + "\n```\n")}, noRowRoot},
		{"row only in a block indented by spaces", "pkg/canon", &fstest.MapFile{Data: []byte("# `dir`\n\n    " + rowApache + "\n")}, noRowRoot},
		{"row only in a block indented by a tab", "pkg/canon", &fstest.MapFile{Data: []byte("# `dir`\n\n\t" + rowApache + "\n")}, noRowRoot},
		{"row only in a comment of several lines", "pkg/canon", &fstest.MapFile{Data: []byte("# `dir`\n\n<!--\n" + rowApache + "\n-->\n")}, noRowRoot},
		{"row only in an unclosed comment", "pkg/canon", &fstest.MapFile{Data: []byte("# `dir`\n\n<!-- example\n" + rowApache + "\n")}, noRowRoot},
		{"row on the line that closes a comment", "pkg/canon", &fstest.MapFile{Data: []byte("# `dir`\n\n<!--\n--> " + rowApache + "\n")}, noRowRoot},
		{"row after a comment on the same line", "pkg/canon", &fstest.MapFile{Data: []byte("# `dir`\n\n<!-- x --> " + rowApache + "\n")}, noRowRoot},
		{"licence only in a comment inside the row", "pkg/canon", readme("| Licence | <!-- Apache-2.0 --> |"), "pkg/canon: README.md licence row does not name Apache-2.0, the licence of this path (ADR 0010)"},
		{"README is a symbolic link", "pkg/canon", &fstest.MapFile{Data: []byte("../other/README.md"), Mode: fs.ModeSymlink}, "pkg/canon: README.md is a symbolic link; expected a regular file with a licence row naming Apache-2.0 (ADR 0010)"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fsys := fstest.MapFS{tt.dir + "/README.md": tt.file, "pkg/other/README.md": readme(rowApache)}

			if got := layout.CheckLicences([]string{tt.dir}, fsys); !slices.Equal(got, []string{tt.want}) {
				t.Errorf("problems =\n%q\nwant\n%q", got, []string{tt.want})
			}
		})
	}
}

// TestCheckLicencesRefusesALinkOutOfTheRepository repeats the symbolic link
// control on a real file system, the one that the command reads: the target
// lies outside the root and holds the right row.
func TestCheckLicencesRefusesALinkOutOfTheRepository(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	root := filepath.Join(base, "repo")
	outside := filepath.Join(base, "README.md")

	if err := os.MkdirAll(filepath.Join(root, "pkg", "canon"), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(outside, readme(rowApache).Data, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(outside, filepath.Join(root, "pkg", "canon", "README.md")); err != nil {
		t.Fatal(err)
	}

	want := []string{"pkg/canon: README.md is a symbolic link; expected a regular file with a licence row naming Apache-2.0 (ADR 0010)"}
	if got := layout.CheckLicences([]string{"pkg/canon"}, os.DirFS(root)); !slices.Equal(got, want) {
		t.Errorf("problems = %q, want %q", got, want)
	}
}

// An example or a comment beside the real row neither hides it nor makes a
// second row.
func TestCheckLicencesIgnoresHiddenTextBesideTheRow(t *testing.T) {
	t.Parallel()

	for name, text := range map[string]string{
		"fenced example after the row":   rowApache + "\n\n```\n| | |\n|---|---|\n" + rowProprietary + "\n```\n",
		"indented example after the row": rowApache + "\n\n    " + rowProprietary + "\n",
		"comment after the row":          rowApache + "\n\n<!--\n" + rowProprietary + "\n-->\n",
		"comment before the row":         "<!-- one --> <!-- two\n```\n-->\n" + rowApache + "\n",
		"comment inside the row":         "| Licence | Apache-2.0 <!-- not proprietary --> |\n",
		"comment marker inside a fence":  "```\n<!--\n```\n" + rowApache + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fsys := fstest.MapFS{"pkg/canon/README.md": &fstest.MapFile{Data: []byte("# `dir`\n\n" + text)}}

			if problems := layout.CheckLicences([]string{"pkg/canon"}, fsys); len(problems) != 0 {
				t.Errorf("problems = %q, want none", problems)
			}
		})
	}
}

// FuzzCheckLicences: for any README text the check does not panic, no text
// passes that does not name Apache-2.0, and no text passes inside a comment.
func FuzzCheckLicences(f *testing.F) {
	for _, seed := range []string{
		rowApache, rowRootModule, rowProprietary, rowNoLicence,
		"| Licence | Apache-2.0 or proprietary |", "```\n" + rowApache + "\n```", "|||||", "| Licence |", "",
		"<!--\n" + rowApache + "\n-->", "    " + rowApache, "| Licence | Apache-2.0 <!-- x --> |",
	} {
		f.Add([]byte("| | |\n|---|---|\n" + seed + "\n"))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		fsys := fstest.MapFS{"pkg/canon/README.md": &fstest.MapFile{Data: data}}

		if problems := layout.CheckLicences([]string{"pkg/canon"}, fsys); len(problems) == 0 && !bytes.Contains(data, []byte("Apache-2.0")) {
			t.Fatalf("a README passed without naming Apache-2.0: %q", data)
		}

		if bytes.Contains(data, []byte("-->")) {
			return
		}

		fsys["pkg/canon/README.md"] = &fstest.MapFile{Data: slices.Concat([]byte("<!--\n"), data, []byte("\n-->\n"))}

		if problems := layout.CheckLicences([]string{"pkg/canon"}, fsys); len(problems) == 0 {
			t.Fatalf("a README passed with its text in a comment: %q", data)
		}
	})
}

// docs/ is the one manifest directory to which ADR 0010 gives no licence; the
// exemption is pinned here so that it stays visible (an open
// project question).
func TestCheckLicencesLeavesDocsUnassigned(t *testing.T) {
	t.Parallel()

	fsys := fstest.MapFS{"docs/README.md": readme(rowOtherHeader)}

	if problems := layout.CheckLicences([]string{"docs"}, fsys); len(problems) != 0 {
		t.Fatalf("problems = %q, want none", problems)
	}
}

func TestRunExitsOneNamingDirectoryAndLicence(t *testing.T) {
	t.Parallel()

	fsys := fstest.MapFS{
		"pkg/canon/README.md":           readme(rowRootModule),
		"integrations/docker/README.md": readme(rowProprietary),
	}
	files := []string{"integrations/docker/README.md", "pkg/canon/README.md"}

	var stdout bytes.Buffer

	if code := layout.Run([]string{"integrations/docker", "pkg/canon"}, files, fsys, &stdout); code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}

	want := "integrations/docker: README.md licence row does not name Apache-2.0, the licence of this path (ADR 0010)\n"
	if !strings.Contains(stdout.String(), want) {
		t.Errorf("stdout = %q, want it to contain %q", stdout.String(), want)
	}
}

func TestManifestListsTheWave5FollowUps(t *testing.T) {
	t.Parallel()

	if dirs := layout.Manifest(); !slices.Contains(dirs, "integrations/docker") {
		t.Errorf("manifest lacks %q", "integrations/docker")
	}
}

// repositoryRoot returns the nearest directory above this package that holds a
// go.mod, so that the tests below do not depend on the depth of the package.
func repositoryRoot(t *testing.T) string {
	t.Helper()

	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}

	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}

		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod above this package: the repository root was not found")
		}

		dir = parent
	}
}

// TestRepositoryReadmesCarryTheirLicence runs the licence check on the READMEs
// of this repository, so that the gate and the tree cannot drift apart.
func TestRepositoryReadmesCarryTheirLicence(t *testing.T) {
	t.Parallel()

	if problems := layout.CheckLicences(layout.Manifest(), os.DirFS(repositoryRoot(t))); len(problems) != 0 {
		t.Fatalf("problems:\n%s", strings.Join(problems, "\n"))
	}
}

// mapProblems compares the top-level directories of dirs with the table
// "Repository map" of the root README, which states the licence of each path.
// A directory that the table lacks or gives another licence is a problem.
func mapProblems(readme string, dirs []string) []string {
	_, section, _ := strings.Cut(readme, "\n## Repository map\n")
	section, _, _ = strings.Cut(section, "\n## ")

	licences := map[string]string{}

	for _, line := range strings.Split(section, "\n") {
		cells := strings.Split(line, "|")
		if len(cells) != 5 {
			continue
		}

		for _, name := range strings.Split(cells[1], ",") {
			top, _, _ := strings.Cut(strings.Trim(name, " `"), "/")
			licences[top] = strings.TrimSpace(cells[3])
		}
	}

	var problems []string

	for _, dir := range dirs {
		top, _, _ := strings.Cut(dir, "/")
		if problem := top + ": " + licences[top]; licences[top] != "Apache-2.0" && !slices.Contains(problems, problem) {
			problems = append(problems, problem)
		}
	}

	return problems
}

// TestExpectedLicencesMatchTheRepositoryMap ties the licence that the check
// expects of a path to a published statement: every directory that the check
// holds to Apache-2.0 is Apache-2.0 in the repository map of the root README.
func TestExpectedLicencesMatchTheRepositoryMap(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(filepath.Join(repositoryRoot(t), "README.md"))
	if err != nil {
		t.Fatal(err)
	}

	text := string(data)
	dirs := slices.DeleteFunc(layout.Manifest(), func(dir string) bool { return dir == "docs" })

	if problems := mapProblems(text, dirs); len(problems) != 0 {
		t.Errorf("the repository map does not give these paths Apache-2.0: %q", problems)
	}

	// Negative controls: a map with another licence for bench/ and testdata/,
	// and a README without the map.
	const row = "| `testdata/`, `bench/` |"

	var broken []string

	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, row) {
			line = row + " Vectors | to be decided |"
		}

		broken = append(broken, line)
	}

	want := []string{"bench: to be decided", "testdata: to be decided"}
	if got := mapProblems(strings.Join(broken, "\n"), dirs); !slices.Equal(got, want) {
		t.Errorf("problems of the broken map = %q, want %q", got, want)
	}

	if got := mapProblems("# Secruna\n", []string{"tools/gen"}); !slices.Equal(got, []string{"tools: "}) {
		t.Errorf("problems without a map = %q, want tools", got)
	}
}
