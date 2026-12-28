// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/rules"
)

// The catalogue completeness test (FR-1.22, FR-1.5, FR-1.13,
// NFR-1.2). The rule summary of scan-rules-catalogue §5 is
// read from its copy testdata/catalogue/rules.tsv, which tools/gen/catalogue
// writes and whose test fails when the document and the copy differ. §1.2
// and the "Counts" line are read from the document itself.
const (
	catalogueTSV = "../../../testdata/catalogue/rules.tsv"
	catalogueDoc = "../../../testdata/catalogue/source.md"
	buildRelease = rules.BuildRelease // the release whose rules this build makes active
)

// allowedPending lists the MUST rows that may be missing, with the task that
// adds each rule. That task deletes its line; an entry whose rule is embedded
// fails the test, so the line cannot outlive it.
func allowedPending() map[string]string {
	return map[string]string{}
}

// mergedRules lists the rules that were merged and whose row would otherwise
// be reported as pending or as a later release when the rule is gone: every
// row but the MUST rows of Scan v0.1, which fail without a rule anyway. A
// merged rule adds its id here; a rule removed on purpose deletes it. Both
// are checked, so a deletion is always a visible change of this list.
func mergedRules() []string {
	return strings.Fields(`
		SCN-108 SCN-109 SCN-203 SCN-304 SCN-401 SCN-402 SCN-403 SCN-404 SCN-508 SCN-509
		SCN-510 SCN-511 SCN-512 SCN-513 SCN-609 SCN-621 SCN-622 SCN-624 SCN-625 SCN-626
		SCN-627 SCN-628 SCN-631 SCN-632 SCN-634 SCN-635 SCN-636 SCN-637 SCN-638 SCN-639
		SCN-642 SCN-644 SCN-645 SCN-646 SCN-647 SCN-648 SCN-652 SCN-654 SCN-655 SCN-656
		SCN-657 SCN-658 SCN-704 SCN-705 SCN-707 SCN-711`)
}

// releases maps the catalogue's release column to the rule file's release
// and to the name printed for a later release.
var releases = map[string]struct{ file, name string }{ //nolint:gochecknoglobals // read-only test oracle
	"S1": {"scan-0.1", "Scan v0.1"},
	"S2": {"scan-0.2", "Scan v0.2"},
	"G1": {"guard-0.1", "Guard v0.1"},
}

// catalogueRow is one row of §5, or the comparable part of one rule.
type catalogueRow struct {
	ID, Title, Target, Priority, Severity string
	ASI                                   []string // "ASI0n", sorted
	Release                               string   // S1, S2, G1 (rows) or the file's release (rules)
	TP, TN                                int      // true_positive and true_negative cases with a directory (rules)
}

// rowReport is the verdict on one catalogue row, or on a rule that has none.
type rowReport struct {
	ID, Status string
	Problems   []string // non-empty: the test fails
	Pending    bool     // in this build, no rule yet
	InBuild    bool     // a row of the build's release or of an earlier one
}

func (r rowReport) line() string {
	if len(r.Problems) > 0 {
		return r.ID + "  FAIL: " + strings.Join(r.Problems, "; ")
	}

	return r.ID + "  " + r.Status
}

// readTSV parses the copy of §5.
func readTSV(t *testing.T) []catalogueRow {
	t.Helper()

	path := catalogueTSV

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read the catalogue copy (go run ./tools/gen/catalogue): %v", err)
	}

	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) < 2 || lines[0] != "id\ttitle\ttarget\tpriority\tdefault_severity\tasi\trelease" {
		t.Fatalf("%s: no header or no rows", path)
	}

	rows := make([]catalogueRow, 0, len(lines)-1)
	for i, line := range lines[1:] {
		c := strings.Split(line, "\t")
		if len(c) != 7 {
			t.Fatalf("%s:%d: %d cells, want 7", path, i+2, len(c))
		}

		var asi []string
		for n := range strings.SplitSeq(c[5], ",") {
			asi = append(asi, "ASI"+strings.TrimSpace(n))
		}

		slices.Sort(asi)
		rows = append(rows, catalogueRow{ID: c[0], Title: c[1], Target: c[2], Priority: c[3], Severity: c[4], ASI: asi, Release: c[6]})
	}

	return rows
}

// ruleRow is the comparable part of a rule file; rulesDir holds its cases.
func ruleRow(r *rules.Rule, rulesDir string) catalogueRow {
	row := catalogueRow{
		ID: r.ID, Title: r.Title, Target: r.Target, Priority: r.Priority, Severity: r.Severity.Default,
		ASI: slices.Sorted(slices.Values(r.ASI)), Release: r.Release,
	}

	for _, c := range r.Tests {
		if st, err := fs.Stat(os.DirFS(rulesDir), r.ID+".tests/"+c.Case); err != nil || !st.IsDir() {
			continue // a declared case without a directory is not a fixture
		}

		switch c.Kind {
		case "true_positive":
			row.TP++
		case "true_negative":
			row.TN++
		}
	}

	return row
}

// compare checks, for a build of release build, every catalogue row against
// the rules active in it (embedded), the rows of `secruna rules list --format json` and every rule
// file whatever its release (files), and every rule against the catalogue. A
// row of the release build or an earlier one needs its rule. A later-release
// row must not be active or listed; its rule file, when there is one, must
// match the row. A row on mergedRules must have a rule file. It returns one
// report per catalogue row in catalogue order, then one per rule or
// mergedRules entry without a row.
func compare(build string, rows, embedded, listed, files []catalogueRow, allowed map[string]string) []rowReport {
	byID := func(set []catalogueRow) map[string]catalogueRow {
		m := make(map[string]catalogueRow, len(set))
		for _, r := range set {
			m[r.ID] = r
		}

		return m
	}
	active, list, file, seen := byID(embedded), byID(listed), byID(files), map[string]bool{}
	merged := mergedRules()

	out := make([]rowReport, 0, len(rows))
	for _, row := range rows {
		seen[row.ID] = true
		rel := releases[row.Release]
		in, err := rules.InBuild(rel.file, build)
		rep := rowReport{ID: row.ID, InBuild: in}
		rule, ok := active[row.ID]

		switch {
		case err != nil: // a release column outside the map, or an unknown build
			rep.Problems = append(rep.Problems, "unknown release column or build")
		case !in:
			rep.Status = "later release (" + rel.name + ")"
			if f, ok := file[row.ID]; ok {
				rep.Status += "; rule file checked, not active in a " + build + " build"
				rep.Problems = append(rep.Problems, metadataProblems(row, f, rel.file)...)
			}

			if ok {
				rep.Problems = append(rep.Problems, "active in a "+build+" build")
			}

			if _, ok := list[row.ID]; ok {
				rep.Problems = append(rep.Problems, "shown by rules list in a "+build+" build")
			}
		case !ok && allowed[row.ID] != "" && row.Priority == "MUST":
			rep.Status, rep.Pending = "pending (task "+allowed[row.ID]+")", true
		case !ok && row.Priority == "MUST":
			rep.Problems = append(rep.Problems, "MUST rule missing")
		case !ok:
			rep.Status, rep.Pending = "pending ("+row.Priority+")", true
			if f, ok := file[row.ID]; ok {
				rep.Problems = append(rep.Problems, "rule file not active in a "+build+" build")
				rep.Problems = append(rep.Problems, metadataProblems(row, f, rel.file)...)
			}
		default:
			rep.Status = "ok"
			rep.Problems = append(rep.Problems, metadataProblems(row, rule, rel.file)...)
			if _, stale := allowed[row.ID]; stale {
				rep.Problems = append(rep.Problems, "embedded, but still on the pending allow-list: delete its line")
			}

			if l, ok := list[row.ID]; !ok {
				rep.Problems = append(rep.Problems, "not shown by rules list")
			} else {
				l.Release, l.TP, l.TN = rule.Release, rule.TP, rule.TN
				for _, p := range metadataProblems(row, l, rel.file) {
					rep.Problems = append(rep.Problems, "rules list: "+p)
				}
			}
		}

		_, hasFile := file[row.ID]
		switch isMerged := slices.Contains(merged, row.ID); {
		case isMerged && !hasFile:
			rep.Problems = append(rep.Problems, "the rule was merged and its file is gone")
		case !isMerged && hasFile && (row.Priority != "MUST" || row.Release != "S1"):
			rep.Problems = append(rep.Problems, "rule file not on the merged list: add it to mergedRules")
		}

		out = append(out, rep)
	}

	for _, id := range merged {
		if !seen[id] {
			seen[id] = true
			out = append(out, rowReport{ID: id, Problems: []string{"on the merged list, but no catalogue row"}})
		}
	}

	for _, r := range append(slices.Clone(files), embedded...) {
		if !seen[r.ID] {
			seen[r.ID] = true
			out = append(out, rowReport{ID: r.ID, Problems: []string{"rule has no catalogue row"}})
		}
	}

	for _, r := range listed {
		if _, ok := active[r.ID]; !ok && !seen[r.ID] {
			out = append(out, rowReport{ID: r.ID, Problems: []string{"rules list shows a rule that is not embedded"}})
		}
	}

	return out
}

// metadataProblems names each field in which rule differs from row.
func metadataProblems(row, rule catalogueRow, release string) []string {
	var p []string

	for _, f := range []struct{ name, want, got string }{
		{"title", row.Title, rule.Title},
		{"target", row.Target, rule.Target},
		{"priority", strings.ToLower(row.Priority), rule.Priority},
		{"default severity", row.Severity, rule.Severity},
		{"ASI", strings.Join(row.ASI, ","), strings.Join(rule.ASI, ",")},
		{"release", release, rule.Release},
	} {
		if f.want != f.got {
			p = append(p, fmt.Sprintf("%s %q, catalogue %q", f.name, f.got, f.want))
		}
	}

	if rule.TP < 3 || rule.TN < 3 {
		p = append(p, fmt.Sprintf("%d true_positive and %d true_negative cases, want at least 3 of each", rule.TP, rule.TN))
	}

	return p
}

// releaseCheck is the release gate of build: every row of that release and of
// earlier ones has its rule, and nothing fails.
func releaseCheck(build string, reports []rowReport) error {
	var pending, failing []string

	for _, r := range reports {
		switch {
		case len(r.Problems) > 0:
			failing = append(failing, r.ID)
		case r.InBuild && r.Pending:
			pending = append(pending, r.ID)
		}
	}

	if len(pending)+len(failing) > 0 {
		return fmt.Errorf("release %s not ready: pending %v, failing %v", build, pending, failing)
	}

	return nil
}

// asiTable parses the table of §1.2 into category → sorted rule ids; a
// category "not assessed" maps to an empty list.
func asiTable(doc string) (map[string][]string, error) {
	_, sec, ok := strings.Cut(doc, "\n### 1.2 ")
	if !ok {
		return nil, errors.New("§1.2 not found")
	}

	sec, _, _ = strings.Cut(sec, "\n#")
	row := regexp.MustCompile(`(?m)^\| (ASI\d\d) \| [^|]+ \| ([^|]+) \|$`)
	out := map[string][]string{}

	for _, m := range row.FindAllStringSubmatch(sec, -1) {
		if _, twice := out[m[1]]; twice {
			return nil, fmt.Errorf("§1.2 has two rows for %s", m[1])
		}

		ids, err := asiCell(m[2])
		if err != nil {
			return nil, fmt.Errorf("§1.2 %s: %w", m[1], err)
		}

		out[m[1]] = ids
	}

	for i := 1; i <= 10; i++ {
		if _, ok := out[fmt.Sprintf("ASI%02d", i)]; !ok || len(out) != 10 {
			return nil, fmt.Errorf("§1.2 has %d ASI rows, want ASI01 to ASI10", len(out))
		}
	}

	return out, nil
}

// asiCell parses the rules of a §1.2 cell into sorted ids: "SCN-601" or the
// short "601", separated by commas, with notes in parentheses, or the text
// "not assessed by Scan vX.Y" alone, which gives no ids. Anything else is an
// error.
func asiCell(cell string) ([]string, error) {
	cell = strings.TrimSpace(regexp.MustCompile(`\([^()]*\)`).ReplaceAllString(cell, ""))
	if regexp.MustCompile(`^not assessed by Scan v\d+\.\d+$`).MatchString(strings.Trim(cell, "*")) {
		return []string{}, nil
	}

	var ids []string

	id := regexp.MustCompile(`^(?:SCN-)?(\d{3})$`)
	for part := range strings.SplitSeq(cell, ",") {
		m := id.FindStringSubmatch(strings.TrimSpace(part))
		if m == nil {
			return nil, fmt.Errorf("%q is not a rule id", part)
		}

		if slices.Contains(ids, "SCN-"+m[1]) {
			return nil, fmt.Errorf("SCN-%s is listed twice", m[1])
		}

		ids = append(ids, "SCN-"+m[1])
	}

	slices.Sort(ids)

	return ids, nil
}

// headingProblems checks that every row has exactly one section heading
// "#### SCN-nnn — Title" with the row's title, and every heading a row.
func headingProblems(doc string, rows []catalogueRow) []string {
	titles := map[string][]string{}
	for _, m := range regexp.MustCompile(`(?m)^#### (SCN-\d+)(.*)$`).FindAllStringSubmatch(doc, -1) {
		titles[m[1]] = append(titles[m[1]], strings.TrimPrefix(m[2], " — "))
	}

	var p []string

	for _, r := range rows {
		if got := titles[r.ID]; !slices.Equal(got, []string{r.Title}) {
			p = append(p, fmt.Sprintf("%s: headings %q, §5 title %q", r.ID, got, r.Title))
		}

		delete(titles, r.ID)
	}

	for _, id := range slices.Sorted(maps.Keys(titles)) {
		p = append(p, id+": heading without a row in §5")
	}

	return p
}

// asiMapping computes category → sorted rule ids from rules, ASI01 to ASI10.
func asiMapping(set []catalogueRow) map[string][]string {
	out := map[string][]string{}
	for i := 1; i <= 10; i++ {
		out[fmt.Sprintf("ASI%02d", i)] = []string{}
	}

	for _, r := range set {
		for _, a := range r.ASI {
			out[a] = append(out[a], r.ID)
		}
	}

	for k := range out {
		slices.Sort(out[k])
	}

	return out
}

// countsLine checks the rows against the "Counts" line of §5: the total,
// per target and per release with its priorities.
func countsLine(doc string, rows []catalogueRow) []string {
	m := regexp.MustCompile(`(?m)^Counts: (\d+) rules — ([^.]+)\. By release: (.+?)\. `).FindStringSubmatch(doc)
	if m == nil {
		return []string{"no Counts line in §5"}
	}

	got := map[string]int{"total": len(rows)}
	for _, r := range rows {
		got["target "+r.Target]++
		got["release "+r.Release]++
		got["release "+r.Release+" "+r.Priority]++
	}

	want := map[string]int{}
	want["total"], _ = strconv.Atoi(m[1])

	for part := range strings.SplitSeq(m[2], ", ") {
		name, n, _ := strings.Cut(part, " ")
		want["target "+name], _ = strconv.Atoi(n)
	}

	code := map[string]string{}
	for c, r := range releases {
		code[r.name] = c
	}

	for _, rm := range regexp.MustCompile(`(Scan v0\.\d|Guard v0\.\d) (\d+) \(([^)]*)\)`).FindAllStringSubmatch(m[3], -1) {
		c := code[rm[1]]
		want["release "+c], _ = strconv.Atoi(rm[2])

		for part := range strings.SplitSeq(rm[3], ", ") {
			pri, n, ok := strings.Cut(part, " ")
			if !ok {
				n = rm[2] // "(MUST)": every rule of the release
			}

			want["release "+c+" "+pri], _ = strconv.Atoi(n)
		}
	}

	if want["release S1"] == 0 {
		return []string{"the Counts line names no Scan v0.1 count"}
	}

	var p []string
	for _, k := range slices.Sorted(func(yield func(string) bool) {
		for k := range want {
			if !yield(k) {
				return
			}
		}
	}) {
		if got[k] != want[k] {
			p = append(p, fmt.Sprintf("Counts %s = %d, rows give %d", k, want[k], got[k]))
		}
	}

	return p
}

// catalogueBinary builds secruna once for the test.
func catalogueBinary(t *testing.T) string {
	t.Helper()

	// tools/go is a POSIX shell script; on Windows the toolchain of go.mod is on PATH.
	bin, goTool := filepath.Join(t.TempDir(), "secruna"), "../../../tools/go"
	if runtime.GOOS == "windows" {
		bin, goTool = bin+".exe", "go"
	}
	if out, err := exec.CommandContext(t.Context(), goTool, "build", "-o", bin, "github.com/secruna/secruna/cmd/secruna").CombinedOutput(); err != nil {
		t.Fatalf("build secruna: %v\n%s", err, out)
	}

	return bin
}

// execSecruna runs the binary in dir with an empty environment.
func execSecruna(t *testing.T, bin, dir string, args ...string) (stdout, stderr string, err error) {
	t.Helper()

	var out, errOut bytes.Buffer
	cmd := exec.CommandContext(t.Context(), bin, args...)
	home := filepath.Join(t.TempDir(), "home")
	cmd.Dir, cmd.Env = dir, []string{"HOME=" + home, "USERPROFILE=" + home, "PATH=/usr/bin:/bin"}
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()

	return out.String(), errOut.String(), err
}

// runSecruna is the output of an execSecruna that must exit 0.
func runSecruna(t *testing.T, bin, dir string, args ...string) string {
	t.Helper()

	stdout, stderr, err := execSecruna(t, bin, dir, args...)
	if err != nil {
		t.Fatalf("secruna %s: %v\n%s", strings.Join(args, " "), err, stderr)
	}

	return stdout
}

// listedRules is `secruna rules list --format json` as rows.
func listedRules(t *testing.T, bin string) []catalogueRow {
	t.Helper()

	var list []struct {
		ID              string   `json:"id"`
		Title           string   `json:"title"`
		Target          string   `json:"target"`
		Priority        string   `json:"priority"`
		DefaultSeverity string   `json:"default_severity"`
		ASI             []string `json:"asi"`
	}
	if err := json.Unmarshal([]byte(runSecruna(t, bin, t.TempDir(), "rules", "list", "--format", "json")), &list); err != nil {
		t.Fatalf("rules list --format json: %v", err)
	}

	out := make([]catalogueRow, 0, len(list))
	for _, l := range list {
		out = append(out, catalogueRow{ID: l.ID, Title: l.Title, Target: l.Target, Priority: l.Priority, Severity: l.DefaultSeverity, ASI: slices.Sorted(slices.Values(l.ASI))})
	}

	return out
}

// reportRuleCount is the rule count in the report, written in format, of a
// scan of an empty repository.
func reportRuleCount(t *testing.T, bin, format string) int {
	t.Helper()

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}

	out := runSecruna(t, bin, dir, "scan", ".", "--scope", "repo", "--output", format, "--no-color", "--deterministic", "--today", "2026-11-30")

	n, ok := reportCount(format, out)
	if !ok {
		t.Fatalf("%s report without a rule count: %.200q", format, out)
	}

	return n
}

// headerCount is the rule count of a table report header line; false when
// the line has none.
func headerCount(header string) (int, bool) {
	m := regexp.MustCompile(`^Secruna Scan \S+ · rules \S+ \((\d+)\) · `).FindStringSubmatch(header)
	if m == nil {
		return 0, false
	}

	n, err := strconv.Atoi(m[1])

	return n, err == nil
}

// countProblems compares the rule files on disk with the files loaded, the
// active rules with `rules list`, and the report header with the active rules.
func countProblems(files, loaded, active, listed, header int) []string {
	var p []string
	if files != loaded {
		p = append(p, fmt.Sprintf("rule files %d, loaded %d", files, loaded))
	}

	if active != listed {
		p = append(p, fmt.Sprintf("active %d, rules list %d", active, listed))
	}

	if header != active {
		p = append(p, fmt.Sprintf("report header counts %d rules, %d are embedded", header, active))
	}

	return p
}

// embeddedRows are the built-in rules active in this build as rows.
func embeddedRows(t *testing.T) []catalogueRow {
	t.Helper()

	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatalf("built-in rules: %v", err)
	}

	return toRows(set)
}

// fileRows are all built-in rule files, whatever their release, as rows.
func fileRows(t *testing.T) []catalogueRow {
	t.Helper()

	var cat rules.Catalogue
	set, err := cat.All()
	if err != nil {
		t.Fatalf("built-in rule files: %v", err)
	}

	return toRows(set)
}

func toRows(set []*rules.Rule) []catalogueRow {
	out := make([]catalogueRow, 0, len(set))
	for _, r := range set {
		out = append(out, ruleRow(r, rulesDir))
	}

	return out
}

// TestCatalogueComplete prints one line per catalogue row and fails when a
// row's rule is missing (MUST, or merged before), differs from the row, has
// too few fixtures, is not listed by `secruna rules list`, or belongs to a
// later release; when §1.2 differs from the mapping of the rule files; when
// the Counts line or a section heading differs from the rows; when the rule
// count of a table, json or html report differs from the number of active
// rules; or when the header of `secruna rules show` differs from the row and
// the category names of §1.2.
func TestCatalogueComplete(t *testing.T) {
	t.Parallel() // it builds the binary, which takes seconds

	doc, err := os.ReadFile(catalogueDoc)
	if err != nil {
		t.Fatalf("read the catalogue: %v", err)
	}

	rows, embedded, all := readTSV(t), embeddedRows(t), fileRows(t)
	bin := catalogueBinary(t)
	listed := listedRules(t, bin)

	reports := compare(buildRelease, rows, embedded, listed, all, allowedPending())
	for _, r := range reports {
		t.Log(r.line())

		if len(r.Problems) > 0 {
			t.Errorf("%s: %s", r.ID, strings.Join(r.Problems, "; "))
		}
	}

	for _, p := range append(countsLine(string(doc), rows), headingProblems(string(doc), rows)...) {
		t.Error(p)
	}

	// §1.2 lists the rules of Scan v0.1, whatever the build; a row still
	// pending contributes its catalogue mapping until its rule exists.
	later := func(r catalogueRow) bool { return r.Release != "scan-0.1" }
	mapped := slices.DeleteFunc(slices.Clone(embedded), later)
	for i, r := range reports {
		if i < len(rows) && r.Pending && rows[i].Release == "S1" {
			mapped = append(mapped, rows[i])
		}
	}

	want, err := asiTable(string(doc))
	if err != nil {
		t.Fatal(err)
	}

	if diff := cmp.Diff(want, asiMapping(mapped)); diff != "" {
		t.Errorf("§1.2 (-) differs from the mapping of the rule files (+):\n%s", diff)
	}

	for _, id := range []string{"ASI07", "ASI08", "ASI10"} {
		if got := asiMapping(mapped)[id]; len(got) != 0 {
			t.Errorf("%s is not assessed in Scan v0.1, but rules %v map to it", id, got)
		}
	}

	files, err := filepath.Glob(filepath.Join(rulesDir, "SCN-*.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	for _, format := range countFormats() {
		for _, p := range countProblems(len(files), len(all), len(embedded), len(listed), reportRuleCount(t, bin, format)) {
			t.Errorf("%s report: %s", format, p)
		}
	}

	names, err := asiNameTable(string(doc))
	if err != nil {
		t.Fatal(err)
	}

	for i, row := range rows {
		switch stdout, stderr, err := execSecruna(t, bin, t.TempDir(), "rules", "show", row.ID); {
		case !reports[i].InBuild || reports[i].Pending:
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 2 || stdout != "" {
				t.Errorf("rules show %s, not a rule of this build: %v, output %.200q; want exit code 2 and no output", row.ID, err, stdout)
			}
		case err != nil:
			t.Errorf("rules show %s: %v\n%s", row.ID, err, stderr)
		default:
			for _, p := range showProblems(stdout, row, names) {
				t.Errorf("rules show %s: %s", row.ID, p)
			}
		}
	}

	switch err := releaseCheck(buildRelease, reports); {
	case err != nil && releaseGate:
		t.Errorf("release check: %v", err)
	case err != nil:
		t.Logf("release check (not gating without -tags release): %v", err)
	default:
		t.Logf("release check: %s ready", buildRelease)
	}
}

// TestCatalogueCompleteCatchesDrift is the negative control of
// TestCatalogueComplete: each deliberately broken input over the real rows
// and rule files must be reported, and only the intended row.
func TestCatalogueCompleteCatchesDrift(t *testing.T) {
	t.Parallel()

	rows, embedded, files := readTSV(t), embeddedRows(t), fileRows(t)
	listed := slices.Clone(embedded)

	row := func(set []catalogueRow, id string) int {
		i := slices.IndexFunc(set, func(r catalogueRow) bool { return r.ID == id })
		if i < 0 {
			t.Fatalf("%s not found", id)
		}

		return i
	}

	// A rule file whose default severity was edited, parsed from the real file.
	data, err := os.ReadFile(filepath.Join(rulesDir, "SCN-606.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	edited, err := rules.Parse(bytes.Replace(data, []byte("  default: medium\n"), []byte("  default: high\n"), 1))
	if err != nil || edited.Severity.Default != "high" {
		t.Fatalf("edited SCN-606: %v", err)
	}

	failingBefore := compareIDs(rows, embedded, listed, files)

	type mutation struct {
		name, id, want string
		pending        bool
		change         func(rows, embedded, listed []catalogueRow, allowed map[string]string) ([]catalogueRow, []catalogueRow, []catalogueRow)
	}

	for _, m := range []mutation{
		{"rule severity edited", "SCN-606", `default severity "high", catalogue "medium"`, false, func(r, e, l []catalogueRow, _ map[string]string) ([]catalogueRow, []catalogueRow, []catalogueRow) {
			e[row(e, "SCN-606")] = ruleRow(edited, rulesDir)
			return r, e, l
		}},
		{"catalogue severity edited", "SCN-606", `default severity "medium", catalogue "low"`, false, func(r, e, l []catalogueRow, _ map[string]string) ([]catalogueRow, []catalogueRow, []catalogueRow) {
			r[row(r, "SCN-606")].Severity = "low"
			return r, e, l
		}},
		{"MUST rule missing", "SCN-501", "MUST rule missing", false, func(r, e, l []catalogueRow, _ map[string]string) ([]catalogueRow, []catalogueRow, []catalogueRow) {
			return r, slices.Delete(e, row(e, "SCN-501"), row(e, "SCN-501")+1), slices.Delete(l, row(l, "SCN-501"), row(l, "SCN-501")+1)
		}},
		{"SHOULD rule not merged yet", "SCN-199", "", true, func(r, e, l []catalogueRow, _ map[string]string) ([]catalogueRow, []catalogueRow, []catalogueRow) {
			x := r[row(r, "SCN-108")]
			x.ID = "SCN-199"
			return append(r, x), e, l
		}},
		{"SHOULD rule not active", "SCN-108", "rule file not active", false, func(r, e, l []catalogueRow, _ map[string]string) ([]catalogueRow, []catalogueRow, []catalogueRow) {
			return r, slices.Delete(e, row(e, "SCN-108"), row(e, "SCN-108")+1), slices.Delete(l, row(l, "SCN-108"), row(l, "SCN-108")+1)
		}},
		{"later release active", "SCN-510", "active in a scan-0.1 build", false, func(r, e, l []catalogueRow, _ map[string]string) ([]catalogueRow, []catalogueRow, []catalogueRow) {
			x := r[row(r, "SCN-510")]
			x.Release = "scan-0.2"
			return r, append(e, x), l
		}},
		{"too few fixtures", "SCN-101", "2 true_positive", false, func(r, e, l []catalogueRow, _ map[string]string) ([]catalogueRow, []catalogueRow, []catalogueRow) {
			e[row(e, "SCN-101")].TP = 2
			return r, e, l
		}},
		{"rule release changed", "SCN-102", `release "scan-0.2", catalogue "scan-0.1"`, false, func(r, e, l []catalogueRow, _ map[string]string) ([]catalogueRow, []catalogueRow, []catalogueRow) {
			e[row(e, "SCN-102")].Release = "scan-0.2"
			return r, e, l
		}},
		{"not listed", "SCN-701", "not shown by rules list", false, func(r, e, l []catalogueRow, _ map[string]string) ([]catalogueRow, []catalogueRow, []catalogueRow) {
			return r, e, slices.Delete(l, row(l, "SCN-701"), row(l, "SCN-701")+1)
		}},
		{"listed with another title", "SCN-702", "rules list: title", false, func(r, e, l []catalogueRow, _ map[string]string) ([]catalogueRow, []catalogueRow, []catalogueRow) {
			l[row(l, "SCN-702")].Title = "Another title"
			return r, e, l
		}},
		{"rule without a row", "SCN-799", "no catalogue row", false, func(r, e, l []catalogueRow, _ map[string]string) ([]catalogueRow, []catalogueRow, []catalogueRow) {
			return r, append(e, catalogueRow{ID: "SCN-799"}), l
		}},
		{"stale allow-list", "SCN-101", "still on the pending allow-list", false, func(r, e, l []catalogueRow, a map[string]string) ([]catalogueRow, []catalogueRow, []catalogueRow) {
			a["SCN-101"] = "some-task"
			return r, e, l
		}},
		{"MUST not on the allow-list", "SCN-710", "MUST rule missing", false, func(r, e, l []catalogueRow, a map[string]string) ([]catalogueRow, []catalogueRow, []catalogueRow) {
			delete(a, "SCN-710") // and its rule absent, also once it exists
			absent := func(x catalogueRow) bool { return x.ID == "SCN-710" }
			return r, slices.DeleteFunc(e, absent), slices.DeleteFunc(l, absent)
		}},
	} {
		t.Run(m.name, func(t *testing.T) {
			t.Parallel()

			allowed := allowedPending()
			r, e, l := m.change(slices.Clone(rows), slices.Clone(embedded), slices.Clone(listed), allowed)
			var hit *rowReport
			for _, rep := range compare(buildRelease, r, e, l, slices.Clone(files), allowed) {
				switch {
				case rep.ID == m.id:
					hit = &rep
				case len(rep.Problems) > 0 && !slices.Contains(failingBefore, rep.ID):
					t.Errorf("unrelated report %s", rep.line())
				}
			}

			switch {
			case hit == nil:
				t.Fatalf("no report for %s", m.id)
			case m.pending && (len(hit.Problems) > 0 || !hit.Pending || hit.Status != "pending (SHOULD)"):
				t.Errorf("%s: got %q, want pending (SHOULD) without failure", m.id, hit.line())
			case !m.pending && !strings.Contains(hit.line(), m.want):
				t.Errorf("%s: got %q, want a failure containing %q", m.id, hit.line(), m.want)
			}

			if err := releaseCheck(buildRelease, compare(buildRelease, r, e, l, slices.Clone(files), allowed)); err == nil {
				t.Error("the release check passed with a missing, pending or failing row")
			}
		})
	}
}

// TestCatalogueGuardRuleNotActive: SCN-711 ships with
// Guard v0.1. Its rule file is loaded and checked against its row, but it is
// not active in a scan-0.1 build, and the completeness check refuses it there.
func TestCatalogueGuardRuleNotActive(t *testing.T) {
	t.Parallel()

	rows, embedded, files := readTSV(t), embeddedRows(t), fileRows(t)
	byID := func(set []catalogueRow, id string) (catalogueRow, bool) {
		i := slices.IndexFunc(set, func(r catalogueRow) bool { return r.ID == id })
		if i < 0 {
			return catalogueRow{}, false
		}
		return set[i], true
	}

	if row, ok := byID(rows, "SCN-711"); !ok || row.Release != "G1" {
		t.Fatalf("catalogue row SCN-711 = %+v, want release G1", row)
	}

	file, ok := byID(files, "SCN-711")
	if !ok || file.Release != "guard-0.1" {
		t.Fatalf("rule file SCN-711 = %+v, %v; want a rule file with release guard-0.1", file, ok)
	}

	if _, active := byID(embedded, "SCN-711"); active {
		t.Fatalf("SCN-711 is active in a %s build", buildRelease)
	}

	report := func(e, f []catalogueRow) rowReport {
		for _, r := range compare(buildRelease, rows, e, slices.Clone(e), f, allowedPending()) {
			if r.ID == "SCN-711" {
				return r
			}
		}
		t.Fatal("no report for SCN-711")
		return rowReport{}
	}

	if r := report(slices.Clone(embedded), slices.Clone(files)); len(r.Problems) > 0 || r.InBuild ||
		!strings.Contains(r.Status, "later release (Guard v0.1)") || !strings.Contains(r.Status, "rule file checked") {
		t.Errorf("SCN-711 as built: %q, want a later release (Guard v0.1) with its file checked", r.line())
	}

	if r := report(append(slices.Clone(embedded), file), slices.Clone(files)); !slices.Contains(r.Problems, "active in a "+buildRelease+" build") {
		t.Errorf("SCN-711 active in a %s build: %q, want a failure", buildRelease, r.line())
	}

	wrong := slices.Clone(files)
	wrong[slices.IndexFunc(wrong, func(r catalogueRow) bool { return r.ID == "SCN-711" })].Release = "scan-0.1"
	if r := report(slices.Clone(embedded), wrong); !strings.Contains(r.line(), `release "scan-0.1", catalogue "guard-0.1"`) {
		t.Errorf("SCN-711 file with release scan-0.1: %q, want a release failure", r.line())
	}
}

// TestCatalogueGuardBuild: in a guard-0.1 build the rules of every release up
// to Guard v0.1 are active, so each row must be complete, and a rule that is
// missing or not listed fails, SCN-711 and an earlier release's rule alike.
func TestCatalogueGuardBuild(t *testing.T) {
	t.Parallel()

	const build = "guard-0.1"

	rows, files := readTSV(t), fileRows(t)
	without := func(id string) []catalogueRow {
		return slices.DeleteFunc(slices.Clone(files), func(r catalogueRow) bool { return r.ID == id })
	}

	for _, r := range compare(build, rows, files, files, files, allowedPending()) {
		if r.Status != "ok" || len(r.Problems) > 0 || !r.InBuild {
			t.Errorf("complete %s build: %q, want ok and in the build", build, r.line())
		}
	}

	for _, tc := range []struct {
		name, id, want   string
		embedded, listed []catalogueRow
	}{
		{"Guard rule missing", "SCN-711", "MUST rule missing", without("SCN-711"), without("SCN-711")},
		{"Scan rule missing", "SCN-501", "MUST rule missing", without("SCN-501"), without("SCN-501")},
		{"Guard rule not listed", "SCN-711", "not shown by rules list", files, without("SCN-711")},
	} {
		for _, r := range compare(build, rows, tc.embedded, tc.listed, files, allowedPending()) {
			switch {
			case r.ID == tc.id && !slices.Contains(r.Problems, tc.want):
				t.Errorf("%s: got %q, want a failure %q", tc.name, r.line(), tc.want)
			case r.ID != tc.id && len(r.Problems) > 0:
				t.Errorf("%s: unrelated report %q", tc.name, r.line())
			}
		}
	}
}

// compareIDs are the ids that fail on the unmodified input (none, once the
// catalogue is complete); a mutation test ignores them.
func compareIDs(rows, embedded, listed, files []catalogueRow) []string {
	var ids []string

	for _, r := range compare(buildRelease, rows, embedded, listed, files, allowedPending()) {
		if len(r.Problems) > 0 {
			ids = append(ids, r.ID)
		}
	}

	return ids
}

// TestCatalogueCheckers is the negative control of the §1.2, Counts, rule
// count and release checks.
func TestCatalogueCheckers(t *testing.T) {
	t.Parallel()

	doc, err := os.ReadFile(catalogueDoc)
	if err != nil {
		t.Fatal(err)
	}

	rows := readTSV(t)

	t.Run("Counts", func(t *testing.T) {
		t.Parallel()

		if p := countsLine(string(doc), rows[1:]); len(p) == 0 {
			t.Error("a missing row passed the Counts check")
		}

		changed := slices.Clone(rows)
		changed[0].Priority = "SHOULD"
		if p := countsLine(string(doc), changed); len(p) == 0 {
			t.Error("a changed priority passed the Counts check")
		}

		if p := countsLine("no counts here", rows); len(p) == 0 {
			t.Error("a document without a Counts line passed")
		}
	})

	t.Run("rule counts", func(t *testing.T) {
		t.Parallel()

		const n = 46
		if p := countProblems(n, n, n, n, n); len(p) != 0 {
			t.Errorf("equal counts refused: %v", p)
		}

		for name, c := range map[string][5]int{
			"rule file not loaded":   {n + 1, n, n, n, n},
			"rule loaded, no file":   {n, n + 1, n, n, n},
			"active rule not listed": {n, n, n, n - 1, n},
			"listed, not active":     {n, n, n, n + 1, n},
			"header counts one more": {n, n, n, n, n + 1},
			"header counts zero":     {n, n, n, n, 0},
			"rule active, not shown": {n, n, n + 1, n, n},
		} {
			if p := countProblems(c[0], c[1], c[2], c[3], c[4]); len(p) == 0 {
				t.Errorf("%s: counts %v passed", name, c)
			}
		}

		if got, ok := headerCount("Secruna Scan 0.1.0 · rules 2026.11 (46) · repo ."); !ok || got != n {
			t.Errorf("headerCount of a valid header = %d, %v; want %d, true", got, ok, n)
		}

		for _, h := range []string{
			"",
			"Secruna Scan 0.1.0 · rules 2026.11 · repo .",
			"Secruna Scan 0.1.0 · rules 2026.11 () · repo .",
			"Secruna Scan 0.1.0 · rules 2026.11 (x46) · repo .",
			"Secruna Scan 0.1.0 · rules 2026.11 (99999999999999999999) · repo .",
			"  Secruna Scan 0.1.0 · rules 2026.11 (46) · repo .",
		} {
			if got, ok := headerCount(h); ok {
				t.Errorf("headerCount(%q) = %d, want no count", h, got)
			}
		}
	})

	t.Run("ASI table", func(t *testing.T) {
		t.Parallel()

		want, err := asiTable(string(doc))
		if err != nil {
			t.Fatal(err)
		}

		var s1 []catalogueRow
		for _, r := range rows {
			if r.Release == "S1" {
				s1 = append(s1, r)
			}
		}

		if diff := cmp.Diff(want, asiMapping(s1)); diff != "" {
			t.Fatalf("§1.2 and the S1 rows of §5 disagree:\n%s", diff)
		}

		s1[0].ASI = []string{"ASI07"}
		if cmp.Equal(want, asiMapping(s1)) {
			t.Error("a rule mapped to ASI07 passed the §1.2 comparison")
		}

		if _, err := asiTable(strings.Replace(string(doc), "| ASI10 |", "| ASI11 |", 1)); err == nil {
			t.Error("a §1.2 table without ASI10 parsed")
		}
	})

	t.Run("release", func(t *testing.T) {
		t.Parallel()

		ok := []rowReport{{ID: "SCN-101", Status: "ok", InBuild: true}, {ID: "SCN-510", Status: "later release (Scan v0.2)"}}
		if err := releaseCheck(buildRelease, ok); err != nil {
			t.Errorf("complete release refused: %v", err)
		}

		for _, bad := range []rowReport{
			{ID: "SCN-710", Status: "pending (task S1B-action-base-config)", Pending: true, InBuild: true},
			{ID: "SCN-108", Status: "pending (SHOULD)", Pending: true, InBuild: true},
			{ID: "SCN-101", Problems: []string{"MUST rule missing"}, InBuild: true},
		} {
			if err := releaseCheck(buildRelease, append(slices.Clone(ok), bad)); err == nil {
				t.Errorf("release check passed with %s", bad.line())
			}
		}
	})
}
