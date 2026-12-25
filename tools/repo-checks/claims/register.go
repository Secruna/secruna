// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claims

import (
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"path"
	"regexp"
	"strings"

	"github.com/secruna/secruna/tools/repo-checks/requiredtests"
)

var errNoTable = errors.New("has no register table")

// row is one row of the register (claims-register.md §2).
type row struct {
	line                                    int
	id, claim, backing, kind, since, status string
	where                                   []string
	malformed                               bool
}

type register struct {
	path     string
	rows     []*row
	byID     map[string]*row
	findings []finding
}

// parseRegister reads the one table of docs/claims.md whose first header cell
// is "Id". A register without that table cannot be checked.
func parseRegister(file, content string) (*register, error) {
	reg := &register{path: file, byID: map[string]*row{}}
	idSyntax := regexp.MustCompile(`^CLM-[a-z0-9]+(-[a-z0-9]+){1,5}$`)
	withdrawn := regexp.MustCompile(`^withdrawn \d{4}-\d{2}-\d{2}$`)
	releases := map[string]bool{"S1": true, "S2": true, "G1": true, "CB": true, "C1": true, "E1": true}

	lines := strings.Split(content, "\n")
	start := -1

	for i, line := range lines {
		if cells := splitRow(line); len(cells) > 0 && cells[0] == "Id" && i+1 < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i+1]), "|---") {
			start = i + 2

			break
		}
	}

	if start < 0 {
		return nil, fmt.Errorf("%s %w", file, errNoTable)
	}

	for i := start; i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), "|"); i++ {
		cells := splitRow(lines[i])
		r := &row{line: i + 1}
		reg.rows = append(reg.rows, r)

		bad := func(reason string) {
			r.malformed = true
			reg.findings = append(reg.findings, finding{
				Code: "CLAIM006", File: file, Line: r.line, ID: r.id, Message: "malformed row: " + reason,
			})
		}

		if len(cells) != 7 {
			bad(fmt.Sprintf("%d columns, want 7", len(cells)))

			continue
		}

		r.id, r.claim, r.backing, r.kind, r.since, r.status = cells[0], cells[1], cells[3], cells[4], cells[5], cells[6]

		for _, where := range strings.Split(cells[2], ";") {
			if where = strings.TrimSpace(where); where != "" {
				r.where = append(r.where, where)
			}
		}

		prefix, _, _ := strings.Cut(r.backing, ":")

		switch {
		case !idSyntax.MatchString(r.id):
			bad("id syntax")
		case reg.byID[r.id] != nil:
			bad("duplicate id " + r.id)
		case prefix != r.kind || (r.kind != "test" && r.kind != "job" && r.kind != "doc"):
			bad("kind and backing prefix differ")
		case !releases[r.since]:
			bad("unknown release " + r.since)
		case r.status != "active" && !withdrawn.MatchString(r.status):
			bad("unknown status")
		case r.claim == "" || (r.status == "active" && len(r.where) == 0):
			bad("empty claim or empty \"Where it appears\"")
		}

		if reg.byID[r.id] == nil {
			reg.byID[r.id] = r
		}
	}

	return reg, nil
}

// splitRow returns the trimmed cells of a Markdown table row. A pipe after a
// backslash belongs to its cell and is returned as the pipe it renders.
func splitRow(line string) []string {
	rest, ok := strings.CutPrefix(strings.TrimSpace(line), "|")
	if !ok {
		return nil
	}

	var cells []string

	start := 0

	for i := range len(rest) {
		if rest[i] == '|' && (i == 0 || rest[i-1] != '\\') {
			cells = append(cells, rest[start:i])
			start = i + 1
		}
	}

	// The closing pipe of a row is optional.
	if start < len(rest) || len(cells) == 0 {
		cells = append(cells, rest[start:])
	}

	for i := range cells {
		cells[i] = strings.TrimSpace(strings.ReplaceAll(cells[i], `\|`, "|"))
	}

	return cells
}

// crossCheck ties markers to rows: CLAIM001 to CLAIM004, and CLAIM006 for a
// marker of a withdrawn row.
func crossCheck(opts options, reg *register, markers []marker) []finding {
	var findings []finding

	marked := map[string]map[string]bool{} // id -> file -> marked

	for _, m := range markers {
		r := reg.byID[m.id]

		switch {
		case r == nil:
			findings = append(findings, finding{"CLAIM001", m.file, m.line, m.id, fmt.Sprintf("claim marker %s has no row in %s", m.id, reg.path)})

			continue
		case r.malformed:
			continue
		case r.status != "active":
			findings = append(findings, finding{"CLAIM006", reg.path, r.line, r.id, "malformed row: withdrawn row with a marker in " + m.file})

			continue
		}

		if marked[m.id] == nil {
			marked[m.id] = map[string]bool{}
		}

		marked[m.id][m.file] = true

		if !contains(r.where, m.file) {
			findings = append(findings, finding{"CLAIM002", m.file, m.line, m.id, m.id + " is marked in a path its row does not list"})
		}

		if !strings.Contains(normalise(m.text), normalise(r.claim)) {
			findings = append(findings, finding{"CLAIM004", m.file, m.line, m.id, "text marked " + m.id + " does not contain the registered sentence"})
		}
	}

	for _, r := range reg.rows {
		if r.malformed || r.status != "active" {
			continue
		}

		for _, where := range r.where {
			if !marked[r.id][where] {
				findings = append(findings, finding{"CLAIM002", reg.path, r.line, r.id, r.id + " has no marker in " + where})
			}
		}

		switch {
		case !backed(opts.root, r.backing):
			findings = append(findings, finding{"CLAIM003", reg.path, r.line, r.id, r.id + " backing does not exist: " + r.backing})
		case r.kind == "test" && !required(opts.root, opts.module, opts.nested, r.backing):
			findings = append(findings, finding{"CLAIM003", reg.path, r.line, r.id, r.id + " backing is not in " + requiredTestsPath + ": " + r.backing})
		}
	}

	return findings
}

func contains(list []string, item string) bool {
	for _, entry := range list {
		if entry == item {
			return true
		}
	}

	return false
}

// backed reports whether the backing exists (claims-register.md §2, column
// Backing). Anything it cannot confirm is "does not exist".
func backed(root, backing string) bool {
	kind, target, _ := strings.Cut(backing, ":")

	switch kind {
	case "test":
		dir, name, ok := strings.Cut(target, "#")

		return ok && testExists(root, dir, name)
	case "doc":
		file, anchor, ok := strings.Cut(target, "#")

		return ok && anchorExists(root, file, anchor)
	case "job":
		workflow, job, ok := strings.Cut(target, " / ")

		return ok && jobExists(root, workflow, job)
	default:
		return false
	}
}

// testExists reports whether a _test.go file of dir that a required-tests run
// compiles declares the test, and the test holds no call of Skip, Skipf or
// SkipNow. A skip inside a helper function is not seen here; the required-tests
// gate fails on a test that skipped.
func testExists(root, dir, name string) bool {
	if !regexp.MustCompile(`^Test[A-Za-z0-9_]*$`).MatchString(name) {
		return false
	}

	for _, entry := range readDir(root, dir) {
		if !strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}

		content, err := readFile(root, path.Join(dir, entry.Name()))
		if err == nil && compiled(entry.Name(), content) && declares(content, name) {
			return true
		}
	}

	return false
}

// compiled reports whether the file name and the build constraints select the
// file on the CI platform, linux/amd64, in one of the two builds a
// required-tests run uses: without build tags, or with the tag "integration".
// A test the run of its repository does not compile is still caught: a backing
// must be in the manifest, and that gate fails on a listed test that did not run.
func compiled(name, content string) bool {
	for _, tags := range [][]string{nil, {"integration"}} {
		ctx := build.Default
		ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled, ctx.BuildTags = "linux", "amd64", true, tags
		ctx.OpenFile = func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(content)), nil }

		if match, err := ctx.MatchFile(".", name); err == nil && match {
			return true
		}
	}

	return false
}

// declares reports whether the Go source declares the test function name and
// the function never skips.
func declares(content, name string) bool {
	file, err := parser.ParseFile(token.NewFileSet(), "", content, parser.SkipObjectResolution)
	if err != nil {
		return false
	}

	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == name {
			return !skips(fn)
		}
	}

	return false
}

func skips(fn *ast.FuncDecl) bool {
	found := false

	ast.Inspect(fn, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				switch sel.Sel.Name {
				case "Skip", "Skipf", "SkipNow":
					found = true
				}
			}
		}

		return !found
	})

	return found
}

// requiredTestsPath is the required-tests manifest (gate G15).
const requiredTestsPath = requiredtests.DefaultManifest

// required reports whether the test of a test backing is listed under module in the
// required-tests manifest, so that deleting or skipping it fails CI
// (claims-register.md §2). The manifest is read with the parser of the
// requiredtests gate itself: a manifest that gate refuses (absent, unreadable,
// a duplicate entry, an unknown key) lists nothing. A backing under a nested
// repository's directory is looked up in that repository's manifest only.
func required(root, module string, nested []nestedRepo, backing string) bool {
	dir, name, ok := strings.Cut(strings.TrimPrefix(backing, "test:"), "#")
	if !ok {
		return false
	}

	manifest := requiredTestsPath

	for _, n := range nested {
		if rest, found := strings.CutPrefix(path.Clean(dir), n.dir+"/"); found {
			manifest, module, dir = n.dir+"/"+requiredTestsPath, n.module, rest

			break
		}
	}

	content, err := readFile(root, manifest)
	if err != nil {
		return false
	}

	entries, err := requiredtests.ParseManifest(content)
	if err != nil {
		return false
	}

	want := module + "/" + path.Clean(dir)

	for _, entry := range entries {
		if entry.Package == want && entry.Test == name {
			return true
		}
	}

	return false
}

func anchorExists(root, file, anchor string) bool {
	content, err := readFile(root, file)
	if err != nil || anchor == "" {
		return false
	}

	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, "#") && slug(strings.TrimLeft(line, "#")) == anchor {
			return true
		}
	}

	return false
}

// slug is the anchor that GitHub gives a heading: lower case, punctuation
// removed, spaces replaced by hyphens.
func slug(heading string) string {
	var b strings.Builder

	for _, r := range strings.ToLower(strings.TrimSpace(heading)) {
		switch {
		case r == ' ':
			b.WriteRune('-')
		case r == '-' || r == '_' || isWordRune(r):
			b.WriteRune(r)
		}
	}

	return b.String()
}

func jobExists(root, workflow, job string) bool {
	for _, entry := range readDir(root, ".github/workflows") {
		if !strings.HasSuffix(entry.Name(), ".yml") && !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}

		content, err := readFile(root, ".github/workflows/"+entry.Name())
		if err != nil {
			continue
		}

		content = "\n" + strings.ReplaceAll(content, "\r\n", "\n")
		if strings.Contains(content, "\nname: "+workflow+"\n") && strings.Contains(content, "\n    name: "+job+"\n") {
			return true
		}
	}

	return false
}
