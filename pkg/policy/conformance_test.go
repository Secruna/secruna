// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/schema/conformance"
	"github.com/secruna/secruna/pkg/secrets"
)

// examplesFile holds one vector per row of the decision tables of guard-policy-requirements
// §6, with the corrections of policy-language A.12. The rows of Example 7 that hold a
// credential-shaped literal are built by examples_secret_test.go instead.
const (
	conformanceDir = "../../testdata/conformance"
	examplesFile   = "policy-examples.jsonl"
)

// The documents the rows and the corrections are read from (tracked in the repository).
const (
	requirementsDoc = "../../testdata/conformance/policy-example-rows.md"
	languageDoc     = "../../testdata/conformance/policy-trace-rows.md"
)

// docSection returns the lines of a Markdown document from the heading that starts with
// start up to the next heading of the same or a higher level, without fenced code blocks.
func docSection(t *testing.T, file, start string) []string {
	t.Helper()

	level := strings.Index(start, " ")
	var out []string
	in, fenced := false, false

	for line := range strings.SplitSeq(strings.ReplaceAll(string(readFile(t, file)), "\r\n", "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "```"):
			fenced = !fenced
			continue
		case fenced:
			continue
		case strings.HasPrefix(line, start):
			in = true
			continue
		case in && strings.HasPrefix(line, "#") && strings.Index(line, " ") <= level:
			return out
		}

		if in {
			out = append(out, line)
		}
	}

	if !in {
		t.Fatalf("%s: no section %q", file, start)
	}

	return out
}

// exampleRows counts the rows of the decision table of each of the ten examples of
// guard-policy-requirements §6: the table lines whose first cell is a row number.
func exampleRows(t *testing.T) []int {
	t.Helper()

	rows := make([]int, 10)

	for n := range rows {
		for _, line := range docSection(t, requirementsDoc, fmt.Sprintf("### Example %d ", n+1)) {
			cell, _, _ := strings.Cut(strings.TrimPrefix(line, "|"), "|")
			if _, err := strconv.Atoi(strings.TrimSpace(cell)); strings.HasPrefix(line, "|") && err == nil {
				rows[n]++
			}
		}

		if rows[n] == 0 {
			t.Fatalf("%s: Example %d has no decision table", requirementsDoc, n+1)
		}
	}

	return rows
}

// a12Rows returns the first cell of every row of the A.12 table of policy-language, without
// backticks ("5 · row 5", "2 · rule protect-secrets").
func a12Rows(t *testing.T) []string {
	t.Helper()

	var out []string

	for _, line := range docSection(t, languageDoc, "### A.12 ") {
		cell, _, _ := strings.Cut(strings.TrimPrefix(line, "|"), "|")
		cell = strings.TrimSpace(strings.ReplaceAll(cell, "`", ""))
		if strings.HasPrefix(line, "|") && strings.Contains(cell, " · ") && strings.IndexAny(cell, "0123456789") == 0 {
			out = append(out, cell)
		}
	}

	if len(out) == 0 {
		t.Fatalf("%s: no A.12 table", languageDoc)
	}

	return out
}

// exampleLayer is one document a vector is evaluated with, below the built-in layer. A file
// without a directory is an example of docs/examples/policy; replace edits its
// text, each pair exactly once (the derived forms the table rows state, such as "the same
// policy in enforce mode").
type exampleLayer struct {
	File    string      `json:"file"`
	Layer   Layer       `json:"layer"`
	Team    string      `json:"team,omitempty"`
	Replace [][2]string `json:"replace,omitempty"`
}

// exampleCase is one action and the record it must produce. Decision, route and rule are
// those of the record with every rule enforced (the tables assume enforce unless they say
// otherwise); record "actual" compares them with the record under the documents' real modes.
// Enforced is always that of the real record.
type exampleCase struct {
	Action         TestAction    `json:"action"`
	Session        string        `json:"session"`
	Client         string        `json:"client"`
	PermissionMode string        `json:"permission_mode,omitempty"`
	At             string        `json:"at"`
	Teams          []string      `json:"teams"`
	Repo           string        `json:"repo"`
	Decision       string        `json:"decision"`
	Route          string        `json:"route"`
	Rule           string        `json:"rule"`
	Enforced       bool          `json:"enforced"`
	Record         string        `json:"record,omitempty"`
	Would          *schema.Would `json:"would,omitempty"`
	TwoPerson      bool          `json:"two_person,omitempty"`
	OnUnreachable  string        `json:"on_unreachable,omitempty"`
	Exception      string        `json:"exception,omitempty"`
	Note           string        `json:"note,omitempty"`
	// TableRule is the deciding element the table names when the record names another one of
	// the same decision (the A.5.3 tie-break, or a final rule of a higher layer). It must be
	// among the matched rules with the same decision as the record's rule.
	TableRule string `json:"table_rule,omitempty"`
	// ControlUnreachable applies the approval runtime's step for unreachable approvers
	// (guard-runtime §4.4 and the outcome table) to the record before it is compared.
	ControlUnreachable bool `json:"control_unreachable,omitempty"`
	// BeforeUnreachable pins the evaluator record before the test-only runtime projection.
	BeforeUnreachable *schema.Would `json:"before_unreachable,omitempty"`

	content string // secret rows only: the file content of a write, scanned for secrets
}

// exampleVector is one row of one decision table. Check is "decide" (evaluate the action),
// "validate" (decision "rejected", rule the diagnostic code) or "fault" (evaluation without a
// compiled policy). Also lists further actions the same row states.
type exampleVector struct {
	Example   int            `json:"example"`
	Row       int            `json:"row"`
	Check     string         `json:"check"`
	Layers    []exampleLayer `json:"layers"`
	Untrusted bool           `json:"untrusted,omitempty"`
	exampleCase
	Also []exampleCase `json:"also,omitempty"`
	Why  string        `json:"why"`

	detect *secrets.Set // secret rows only: the findings come from this set, not the built-in table
}

func (v exampleVector) name() string { return fmt.Sprintf("example_%02d/row_%02d", v.Example, v.Row) }

// readExampleVectors loads the vector file with the conformance loader (provenance header,
// unique ids, size limits) and decodes each vector strictly: an unknown key is an error.
func readExampleVectors(t *testing.T) []exampleVector {
	t.Helper()

	f, err := conformance.Load(os.DirFS(filepath.FromSlash(conformanceDir)), examplesFile, conformance.Placeholders{})
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	out := make([]exampleVector, 0, len(f.Vectors))

	for _, line := range f.Vectors {
		var v struct {
			ID, Origin string
			exampleVector
		}

		dec := json.NewDecoder(bytes.NewReader(line.Raw))
		dec.DisallowUnknownFields()

		if err := dec.Decode(&v); err != nil {
			t.Fatalf("%s line %d: %v", examplesFile, line.Line, err)
		}

		if want := fmt.Sprintf("E%02d-R%02d", v.Example, v.Row); v.ID != want {
			t.Fatalf("%s line %d: id %s, want %s", examplesFile, line.Line, v.ID, want)
		}

		out = append(out, v.exampleVector)
	}

	return out
}

// TestPolicyExamples: every row of the ten decision tables of guard-policy-requirements §6
// as corrected by policy-language A.12, one sub-test per row named after example and row.
func TestPolicyExamples(t *testing.T) {
	vectors := slices.Concat(readExampleVectors(t), secretVectors(t))
	slices.SortStableFunc(vectors, func(a, b exampleVector) int {
		return cmp.Or(cmp.Compare(a.Example, b.Example), cmp.Compare(a.Row, b.Row))
	})

	rows := exampleRows(t)
	for _, msg := range coverage(vectors, rows) {
		t.Error(msg)
	}

	total := 0
	for _, n := range rows {
		total += n
	}

	t.Logf("%d vectors; the ten tables of guard-policy-requirements.md §6 hold %d rows %v", len(vectors), total, rows)

	cache := docCache{}

	for _, v := range vectors {
		t.Run(v.name(), func(t *testing.T) {
			for _, msg := range vectorFailures(t, v, cache) {
				t.Error(msg)
			}
		})
	}
}

// vectorFailures returns the failure lines of one vector: what checkVector reports, with the
// example, the row and the why of the vector.
func vectorFailures(t *testing.T, v exampleVector, cache docCache) []string {
	t.Helper()

	msgs := checkVector(t, v, cache)
	for i, msg := range msgs {
		msgs[i] = fmt.Sprintf("example %d row %d: %s (%s)", v.Example, v.Row, msg, v.Why)
	}

	return msgs
}

// otherTimes are times at which the time conditions of Examples 9 and 10 differ from those of a
// row dated "any" (Tuesday 2026-11-24 10:00): before the exception is granted, outside working
// hours, after the exception has expired, in the freeze, and at its end.
func otherTimes() []string {
	return []string{"2026-11-22T10:00", "2026-11-28T22:00", "2026-12-06T10:00", "2026-12-23T10:00", "2027-01-05T08:00"}
}

// anyTimeRows returns the rows of the tables whose "Date" or "When" cell is "any", as example
// and row number.
func anyTimeRows(t *testing.T) [][2]int {
	t.Helper()

	var out [][2]int

	for n := range exampleRows(t) {
		column := -1

		for _, line := range docSection(t, requirementsDoc, fmt.Sprintf("### Example %d ", n+1)) {
			if !strings.HasPrefix(line, "|") {
				continue
			}

			cells := strings.Split(strings.ReplaceAll(line, `\|`, ""), "|")[1:]
			for i := range cells {
				cells[i] = strings.TrimSpace(cells[i])
			}

			if cells[0] == "#" {
				column = slices.IndexFunc(cells, func(c string) bool { return c == "Date" || c == "When" })
			}

			if row, err := strconv.Atoi(cells[0]); err == nil && column >= 0 && column < len(cells) && cells[column] == "any" {
				out = append(out, [2]int{n + 1, row})
			}
		}
	}

	return out
}

// failuresAt returns the failure lines of a vector whose cases are all moved to the time at.
func failuresAt(t *testing.T, v exampleVector, at string, cache docCache) []string {
	t.Helper()

	v.At = at
	v.Also = slices.Clone(v.Also)

	for i := range v.Also {
		v.Also[i].At = at
	}

	return vectorFailures(t, v, cache)
}

// TestPolicyExamplesAnyTime: a row whose date is "any" gives the same record at every time of
// otherTimes. As a negative control, a row with a date of its own fails at a time outside
// its time condition.
func TestPolicyExamplesAnyTime(t *testing.T) {
	cache := docCache{}
	vectors := map[[2]int]exampleVector{}

	for _, v := range readExampleVectors(t) {
		vectors[[2]int{v.Example, v.Row}] = v
	}

	rows := anyTimeRows(t)
	for _, example := range []int{9, 10} {
		if !slices.ContainsFunc(rows, func(r [2]int) bool { return r[0] == example }) {
			t.Fatalf("example %d: no row dated any in %v", example, rows)
		}
	}

	for _, row := range rows {
		v, ok := vectors[row]
		if !ok {
			t.Fatalf("example %d row %d: dated any, without a vector", row[0], row[1])
		}

		t.Run(v.name(), func(t *testing.T) {
			for _, at := range otherTimes() {
				for _, msg := range failuresAt(t, v, at, cache) {
					t.Errorf("at %s: %s", at, msg)
				}
			}
		})
	}

	for _, tc := range []struct {
		row      [2]int
		at, want string
	}{
		{[2]int{9, 4}, "2026-11-22T10:00", "decision: want auto, got ask"},
		{[2]int{9, 4}, "2026-12-06T10:00", "decision: want auto, got ask"},
		{[2]int{10, 3}, "2026-12-23T10:00", "decision: want ask, got blocked"},
		{[2]int{10, 4}, "2027-01-05T08:00", "decision: want blocked, got ask"},
		{[2]int{10, 5}, "2027-01-05T08:00", "decision: want blocked, got ask"},
	} {
		if msgs := failuresAt(t, vectors[tc.row], tc.at, cache); !slices.ContainsFunc(msgs, func(m string) bool { return strings.Contains(m, tc.want) }) {
			t.Errorf("negative control: example %d row %d at %s: no failure line holds %q: %q", tc.row[0], tc.row[1], tc.at, tc.want, msgs)
		}
	}
}

// coverage reports every vector that is not a row of the tables or repeats one, and every row
// of the tables (rows[n] rows in example n+1) without a vector.
func coverage(vectors []exampleVector, rows []int) []string {
	var out []string

	seen := map[[2]int]bool{}

	for _, v := range vectors {
		key := [2]int{v.Example, v.Row}
		if v.Example < 1 || v.Example > len(rows) || v.Row < 1 || v.Row > rows[v.Example-1] || seen[key] {
			out = append(out, v.name()+": not a row of the tables, or a second vector for it")
		}

		seen[key] = true
	}

	for e, n := range rows {
		for r := 1; r <= n; r++ {
			if !seen[[2]int{e + 1, r}] {
				out = append(out, exampleVector{Example: e + 1, Row: r}.name()+": a row of the table without a vector")
			}
		}
	}

	return out
}

// checkVector evaluates one vector and returns what differs from its expectation; nothing
// that cannot be evaluated passes.
func checkVector(t *testing.T, v exampleVector, cache docCache) []string {
	t.Helper()

	if v.Why == "" {
		return []string{"the vector gives no why"}
	}

	builtin, err := cache.get(t, exampleLayer{File: builtinFile, Layer: LayerBuiltin})
	if err != nil {
		return []string{err.Error()}
	}
	if problems := exampleBuiltinFinality(builtin); len(problems) != 0 {
		return problems
	}

	var docs []Source

	for _, l := range v.Layers {
		d, err := cache.get(t, l)
		if err != nil {
			return []string{err.Error()}
		}

		docs = append(docs, Source{Doc: d, Team: l.Team})
	}

	switch v.Check {
	case "validate":
		return checkRejected(v, builtin, docs)
	case "fault":
		return checkFault(v, builtin, docs)
	case "decide":
	default:
		return []string{fmt.Sprintf("unknown check %q", v.Check)}
	}

	if v.Example == 7 && v.Row == 6 && v.detect == nil {
		return []string{"example 7 row 6 requires its secret detector"}
	}

	var out []string

	for i, c := range append([]exampleCase{v.exampleCase}, v.Also...) {
		rec, would, err := evaluateCase(v, c, builtin, docs)
		if err != nil {
			out = append(out, fmt.Sprintf("case %d: cannot be evaluated: %v", i+1, err))
			continue
		}

		msgs := compareCase(c, rec, would)
		if c.TableRule != "" {
			msgs = append(msgs, checkDivergence(v.name(), v.Why, c, mergeCase(v, c, builtin, docs), recordOf(c, rec, would))...)
		}

		for _, msg := range msgs {
			out = append(out, fmt.Sprintf("case %d (%s): %s", i+1, testLabel(Test{Action: c.Action}, v.detect != nil), msg))
		}

		if v.Example == 7 && v.Row == 6 && c.Decision == "auto" {
			out = append(out, checkExample7UnlistedContent(t, v, c, builtin, docs)...)
		}
	}

	return out
}

// exampleBuiltinFinality checks the three §10.2 rules used by these examples.
// Decisions alone do not prove these flags, because a blocked rule can still win
// on strictness after its final flag is lost. This is the example fixture's
// contract, not a claim that it contains the entire runtime built-in layer.
func exampleBuiltinFinality(builtin *Document) []string {
	var out []string
	for _, want := range []struct {
		id    string
		final bool
	}{
		{"secrets-read", true},
		{"guard-files-write", true},
		{"secrets-in-args", false},
	} {
		i := slices.IndexFunc(builtin.Rules, func(r Rule) bool { return r.ID == want.id })
		if i < 0 || builtin.Rules[i].Final != want.final {
			out = append(out, fmt.Sprintf("builtin/%s: fixture must contain the rule with final=%t (§10.2)", want.id, want.final))
		}
	}
	return out
}

// docCache holds the parsed documents of a run by layer reference; Merge and Evaluate do not
// change a document.
type docCache map[string]*Document

func (l exampleLayer) key() string { return fmt.Sprintf("%+v", l) }

func (c docCache) get(t *testing.T, l exampleLayer) (*Document, error) {
	t.Helper()

	key := l.key()
	if d, ok := c[key]; ok {
		return d, nil
	}

	d, err := exampleDoc(t, l)
	if err == nil {
		c[key] = d
	}

	return d, err
}

// exampleDoc reads and parses one layer of a vector, with its replacements applied.
func exampleDoc(t *testing.T, l exampleLayer) (*Document, error) {
	t.Helper()

	file := l.File
	if !strings.Contains(file, "/") {
		file = examplesDir + "/" + file
	}

	text := strings.ReplaceAll(string(readFile(t, file)), "\r\n", "\n")
	for _, r := range l.Replace {
		if strings.Count(text, r[0]) != 1 {
			return nil, fmt.Errorf("%s: %q does not occur exactly once", l.File, r[0])
		}

		text = strings.Replace(text, r[0], r[1], 1)
	}

	d, err := Parse([]byte(text), Options{File: l.File, Layer: l.Layer})
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", l.File, err)
	}

	return d, nil
}

// checkRejected validates the layers on the built-in layer and expects the diagnostic code of
// the vector's rule among the errors.
func checkRejected(v exampleVector, builtin *Document, docs []Source) []string {
	if v.Decision != "rejected" || v.Rule == "" {
		return []string{"a validate vector has decision rejected and the diagnostic code as rule"}
	}

	e := Merge(append([]Source{{Doc: builtin}}, docs...), MergeOptions{RepoTrusted: true})

	var codes []string
	for _, d := range Check(e, ValidateOptions{Today: "2026-11-24"}) {
		codes = append(codes, d.Code)
	}

	if !slices.Contains(codes, v.Rule) {
		return []string{fmt.Sprintf("expected diagnostic %s, got %v", v.Rule, codes)}
	}

	return nil
}

// mergeCase merges the built-in layer and the layers of the vector that apply to the case
// (a team overlay only for its teams and repositories).
func mergeCase(v exampleVector, c exampleCase, builtin *Document, docs []Source) *Effective {
	probe := &action.Action{Repo: schema.Repo{Remote: cmp.Or(c.Repo, action.RemoteLocal)}}
	if len(c.Teams) > 0 {
		probe.Identity = &schema.Identity{Teams: c.Teams}
	}

	sources := []Source{{Doc: builtin}}
	for _, s := range docs {
		if s.Doc.Layer != LayerTeam || (*Matcher)(nil).Applies(s.Doc.AppliesTo, probe) {
			sources = append(sources, s)
		}
	}

	return Merge(sources, MergeOptions{RepoTrusted: !v.Untrusted})
}

// subjectOf builds the action of one case on the synthetic device of A.8, with the findings of
// the vector's pattern set for a secret row.
func subjectOf(v exampleVector, c exampleCase, e *Effective, docs []Source) (Subject, error) {
	tc := Test{
		Action: c.Action, Session: c.Session, Client: c.Client, PermissionMode: c.PermissionMode,
		At: c.At, Repo: c.Repo, Teams: c.Teams,
	}

	zone, err := zoneOf(docs[len(docs)-1].Doc)
	if err != nil {
		return Subject{}, err
	}

	s, err := synthetic(tc, e, zone)
	if err != nil {
		return Subject{}, err
	}

	if v.detect != nil {
		s.Action.Secrets = detectWith(v.detect, s.Action, c.content)
	}

	if s.Action.Fingerprint, err = action.Fingerprint(*s.Action); err != nil {
		return Subject{}, err
	}

	return s, nil
}

// checkFault evaluates the vector's own action and session without a compiled policy (an
// internal error, A7 and FR-3.21) and compares the record. As a control, the same action under
// the compiled layers must give another record: otherwise the row would pass on a decision
// the policy gives anyway, not on the failure path.
func checkFault(v exampleVector, builtin *Document, docs []Source) []string {
	s, err := subjectOf(v, v.exampleCase, mergeCase(v, v.exampleCase, builtin, docs), docs)
	if err != nil {
		return []string{fmt.Sprintf("fault: cannot build the action: %v", err)}
	}

	fault := Evaluate(s, nil)
	out := compareCase(v.exampleCase, fault, schema.Decision{})

	if fault.SessionMode != v.Session {
		out = append(out, fmt.Sprintf("fault: session %s, want %s", fault.SessionMode, v.Session))
	}

	rec, _, err := evaluateCase(v, v.exampleCase, builtin, docs)
	switch {
	case err != nil:
		out = append(out, fmt.Sprintf("fault: the compiled control cannot be evaluated: %v", err))
	case rec.Decision == fault.Decision && rec.RuleID == fault.RuleID:
		out = append(out, fmt.Sprintf("fault: the compiled policy gives the same record (%s by %s), so the row does not test the failure path", rec.Decision, rec.RuleID))
	}

	return out
}

// evaluateCase evaluates the action of one case against the built-in layer and the vector's
// layers, under the real modes and with every rule enforced. A team layer takes part only
// where its applies_to selects the case.
func evaluateCase(v exampleVector, c exampleCase, builtin *Document, docs []Source) (schema.Decision, schema.Decision, error) {
	e := mergeCase(v, c, builtin, docs)

	s, err := subjectOf(v, c, e, docs)
	if err != nil {
		return schema.Decision{}, schema.Decision{}, err
	}

	device, err := syntheticDevice()
	if err != nil {
		return schema.Decision{}, schema.Decision{}, err
	}

	actual, err := NewPolicy(e, device)
	if err != nil {
		return schema.Decision{}, schema.Decision{}, err
	}

	all, err := NewPolicy(allEnforced(e), device)
	if err != nil {
		return schema.Decision{}, schema.Decision{}, err
	}

	return Evaluate(s, actual), Evaluate(s, all), nil
}

// selfTestDrift runs one case through RunTests, the embedded-test runner of the product, and
// returns what differs from the records of evaluateCase: the two build and evaluate the action
// separately. want are the records of evaluateCase; the one with every rule enforced is the
// expectation of the embedded test, the real one is compared whole.
func selfTestDrift(c exampleCase, builtin *Document, docs []Source, rec, would schema.Decision) []string {
	under := docs[len(docs)-1]
	d := *under.Doc
	d.Tests = []Test{{
		Action: c.Action, Session: c.Session, Client: c.Client, PermissionMode: c.PermissionMode,
		At: c.At, Repo: c.Repo, Teams: c.Teams,
		Expect: Expect{Decision: Decision(would.Decision), Route: would.Route, Rule: would.RuleID, Enforced: &rec.Enforced},
	}}
	under.Doc = &d

	var out []string

	for _, r := range RunTests(under, TestOptions{Builtin: builtin, Base: docs[:len(docs)-1]}) {
		if r.Failure != nil {
			out = append(out, r.Failure.Message)
		}

		if !reflect.DeepEqual(rec, r.Record) {
			out = append(out, fmt.Sprintf("record of the examples %+v, of the embedded test %+v", rec, r.Record))
		}
	}

	return out
}

// TestPolicyExamplesMatchSelfTest: the runner of the examples and RunTests give the same records
// for every row that an embedded test can state. The rows with an untrusted repository, the
// rejected and the fault rows, and the rows with a credential-shaped value cannot be stated.
// As a negative control, a changed expectation and a changed record are each reported.
func TestPolicyExamplesMatchSelfTest(t *testing.T) {
	cache := docCache{}

	builtin, err := cache.get(t, exampleLayer{File: builtinFile, Layer: LayerBuiltin})
	if err != nil {
		t.Fatal(err)
	}

	compared := 0

	for _, v := range readExampleVectors(t) {
		if v.Check != "decide" || v.Untrusted {
			continue
		}

		var docs []Source

		for _, l := range v.Layers {
			d, err := cache.get(t, l)
			if err != nil {
				t.Fatal(err)
			}

			docs = append(docs, Source{Doc: d, Team: l.Team})
		}

		for i, c := range append([]exampleCase{v.exampleCase}, v.Also...) {
			rec, would, err := evaluateCase(v, c, builtin, docs)
			if err != nil {
				t.Fatalf("%s case %d: %v", v.name(), i+1, err)
			}

			for _, msg := range selfTestDrift(c, builtin, docs, rec, would) {
				t.Errorf("%s case %d: %s", v.name(), i+1, msg)
			}

			compared++

			if compared > 1 {
				continue
			}

			other := would
			other.RuleID = "org/other"

			if len(selfTestDrift(c, builtin, docs, rec, other)) == 0 {
				t.Error("negative control: another deciding rule passed")
			}

			other = rec
			other.SessionMode = "other"

			if len(selfTestDrift(c, builtin, docs, other, would)) == 0 {
				t.Error("negative control: another record passed")
			}
		}
	}

	if compared == 0 {
		t.Fatal("no row was compared")
	}

	t.Logf("%d cases compared", compared)
}

// detectWith returns the findings of a configured pattern set in the input of an action: the
// command line, the MCP argument values, the fetched URL or the content of a write.
func detectWith(set *secrets.Set, a *action.Action, content string) []schema.Secret {
	var out []schema.Secret

	add := func(value, key, where string) {
		for _, m := range set.Detect(value, key) {
			out = append(out, schema.Secret{Pattern: m.Pattern, Where: where})
		}
	}

	switch {
	case a.Shell != nil:
		add(a.Shell.Command, "", "command")
	case a.MCP != nil:
		var args map[string]any
		if json.Unmarshal(a.MCP.Args, &args) == nil {
			for _, k := range slices.Sorted(maps.Keys(args)) {
				if s, ok := args[k].(string); ok {
					add(s, k, "tool_input."+k)
				}
			}
		}
	case a.Fetch != nil:
		add(a.Fetch.URL, "", "url")
	default:
		add(content, "", "content")
	}

	return out
}

// compareCase compares a case with the real record rec and the record with every rule
// enforced; with record "actual", or for a fault vector (would is empty), rec is compared.
func compareCase(c exampleCase, rec, would schema.Decision) []string {
	got := recordOf(c, rec, would)

	var out []string

	diff := func(what string, want, have any) {
		if fmt.Sprint(want) != fmt.Sprint(have) {
			out = append(out, fmt.Sprintf("%s: want %v, got %v", what, want, have))
		}
	}

	if c.ControlUnreachable {
		if c.BeforeUnreachable == nil {
			out = append(out, "control_unreachable requires the expected evaluator record")
		} else {
			diff("before_unreachable", *c.BeforeUnreachable, schema.Would{
				Decision: got.Decision, Route: got.Route, RuleID: got.RuleID,
			})
		}
		got = unreachable(got)
	} else if c.BeforeUnreachable != nil {
		out = append(out, "before_unreachable requires control_unreachable")
	}

	diff("decision", c.Decision, got.Decision)
	diff("route", c.Route, got.Route)
	diff("rule", c.Rule, got.RuleID)
	diff("enforced", c.Enforced, rec.Enforced)

	if c.Would != nil {
		w := schema.Would{}
		if rec.Would != nil {
			w = schema.Would{Decision: rec.Would.Decision, Route: rec.Would.Route, RuleID: rec.Would.RuleID}
		}

		diff("would", *c.Would, w)
	}

	if c.TwoPerson {
		diff("two_person", true, got.Ask != nil && got.Ask.TwoPerson)
	}

	if c.OnUnreachable != "" {
		have := ""
		if got.Ask != nil {
			have = got.Ask.OnUnreachable
		}

		diff("on_unreachable", c.OnUnreachable, have)
	}

	if c.Exception != "" {
		diff("exception_id", c.Exception, got.ExceptionID)
	}

	if c.Note != "" && !slices.Contains(got.CompileNotes, c.Note) {
		out = append(out, fmt.Sprintf("compile note %s: not in %v", c.Note, got.CompileNotes))
	}

	if c.TableRule != "" {
		out = append(out, sameDecision(got.MatchedRules, c.TableRule, got.RuleID)...)
	}

	return out
}

// sameDecision checks that the table's rule matched the action with the same decision as the
// rule the record names, so that the two differ only in which one the record reports.
func sameDecision(matched []schema.MatchedRule, table, decided string) []string {
	decisions := map[string]string{}
	for _, m := range matched {
		decisions[m.RuleID] = m.Decision
	}

	tableDecision, ok := decisions[table]
	if !ok {
		return []string{fmt.Sprintf("table rule %s: not among the matched rules", table)}
	}

	if decided == table || tableDecision != decisions[decided] {
		return []string{fmt.Sprintf("table rule %s: decision %s, the record's rule %s: %q", table, tableDecision, decided, decisions[decided])}
	}

	return nil
}

// recordOf is the record a case is compared with: the record with every rule enforced, or the
// real record with record "actual" or for a fault vector (would is empty).
func recordOf(c exampleCase, rec, would schema.Decision) schema.Decision {
	if c.Record == "actual" || would.Schema == "" {
		return rec
	}

	return would
}

// The mechanisms of A.5.3 by which a record names another rule than its table with the same
// decision: a final rule of a higher layer shadows the table's rule (step 2), or the table's
// rule loses the tie-break of Strictest (higher layer, more conditions, smaller id).
const (
	byFinal    = "A.5.3 step 2"
	byTieBreak = "A.5.3 tie-break"
)

// ruleDivergences returns the register of every row whose record names another rule than its
// table, with the table's rule and the mechanism. A.12 does not list these rows yet; this
// register is the proposal for its entries. A vector with a table rule that
// is not here fails, and so does an entry that no vector uses. A function, not a package
// variable, so that no test can change the register another test reads.
func ruleDivergences() map[string]struct{ table, mechanism string } {
	return map[string]struct{ table, mechanism string }{
		"example_03/row_04": {"org/un-no-network-programs", byTieBreak},
		"example_07/row_02": {"org/secret-in-any-argument", byTieBreak},
		"example_07/row_05": {"org/secret-in-any-argument", byTieBreak},
		"example_07/row_06": {"org/secret-in-any-argument", byTieBreak}, // the unlisted-content control
		"example_07/row_07": {"org/secret-in-any-argument", byTieBreak},
		"example_07/row_08": {"org/secret-in-any-argument", byTieBreak},
		"example_08/row_06": {"org/protect-secrets", byFinal},
	}
}

// checkDivergence proves that the record's rule and the table's rule of a case differ only by
// the registered mechanism of A.5.3, and that the why names that mechanism.
func checkDivergence(name, why string, c exampleCase, e *Effective, got schema.Decision) []string {
	want, ok := ruleDivergences()[name]
	if !ok || want.table != c.TableRule {
		return []string{fmt.Sprintf("table rule %s: not in the register of rule divergences", c.TableRule)}
	}

	mech, out := divergence(e, got, c.TableRule)
	if len(out) == 0 && mech != want.mechanism {
		out = append(out, fmt.Sprintf("table rule %s: the record differs by %s, the register says %s", c.TableRule, mech, want.mechanism))
	}

	if mech != "" && !strings.Contains(why, mech) {
		out = append(out, fmt.Sprintf("table rule %s: the why does not name %s", c.TableRule, mech))
	}

	return out
}

// divergence returns the mechanism of A.5.3 by which the record names its rule instead of the
// table's rule, or the problems when neither mechanism explains the difference.
func divergence(e *Effective, got schema.Decision, table string) (string, []string) {
	status := map[string]string{}
	for _, m := range got.MatchedRules {
		status[m.RuleID] = m.Status
	}

	if status[got.RuleID] != statusApplied || status[table] != statusShadowed {
		return "", []string{fmt.Sprintf("table rule %s: status %q, the record's rule %s: %q", table, status[table], got.RuleID, status[got.RuleID])}
	}

	d, dok := ruleOf(e, got.RuleID)
	tr, tok := ruleOf(e, table)

	switch {
	case !dok || !tok:
		return "", []string{fmt.Sprintf("table rule %s or the record's rule %s: not a rule of the policy", table, got.RuleID)}
	case d.final && rank(d.layer) < rank(tr.layer):
		return byFinal, nil
	case strictness(d.then) == strictness(tr.then) && before(&d, &tr):
		return byTieBreak, nil
	}

	return "", []string{fmt.Sprintf("table rule %s: neither shadowed by a final rule of a higher layer nor behind %s in the tie-break", table, got.RuleID)}
}

// ruleOf finds the rule with a qualified id in the layers of e, with the fields of the
// tie-break.
func ruleOf(e *Effective, id string) (element, bool) {
	for _, l := range e.Layers {
		rest, ok := strings.CutPrefix(id, l.Qualifier)
		if !ok {
			continue
		}

		list := l.Doc.Rules
		if l.Doc.Unattended != nil {
			list = slices.Concat(list, l.Doc.Unattended.Rules)
		}

		for _, r := range list {
			if r.ID == rest {
				return element{id: id, layer: l.Layer, then: r.Then, final: r.Final, leaves: leaves(reflect.ValueOf(r.When))}, true
			}
		}
	}

	return element{}, false
}

// TestPolicyExamplesRuleDivergences: every registered divergence is used by a vector.
func TestPolicyExamplesRuleDivergences(t *testing.T) {
	used := map[string]bool{"example_07/row_06": true} // checked by the unlisted-content control
	for _, v := range slices.Concat(readExampleVectors(t), secretVectors(t)) {
		if v.TableRule != "" {
			used[v.name()] = true
		}
	}

	for _, name := range slices.Sorted(maps.Keys(ruleDivergences())) {
		if !used[name] {
			t.Errorf("%s: registered divergence without a vector", name)
		}
	}
}

// TestPolicyExamplesDivergenceNegativeControl: deliberately broken inputs to the divergence
// check. A record whose rule would lose the tie-break or is not shadowed by a final rule, a why
// without the mechanism, and an unregistered row must each be reported.
func TestPolicyExamplesDivergenceNegativeControl(t *testing.T) {
	vectors := readExampleVectors(t)
	cache := docCache{}

	for _, name := range []string{"example_03/row_04", "example_08/row_06"} {
		i := slices.IndexFunc(vectors, func(v exampleVector) bool { return v.name() == name })
		if i < 0 {
			t.Fatalf("no vector %s", name)
		}

		v := vectors[i]
		e, got := divergenceInput(t, v, cache)

		if msgs := checkDivergence(v.name(), v.Why, v.exampleCase, e, got); len(msgs) != 0 {
			t.Fatalf("%s: the intact vector fails: %v", name, msgs)
		}

		// The table's rule as the record's rule, with the statuses swapped: the order of A.5.3
		// does not put it first.
		swapped := got
		swapped.RuleID = v.TableRule
		swapped.MatchedRules = slices.Clone(got.MatchedRules)

		for j, m := range swapped.MatchedRules {
			switch m.RuleID {
			case got.RuleID:
				swapped.MatchedRules[j].Status = statusShadowed
			case v.TableRule:
				swapped.MatchedRules[j].Status = statusApplied
			}
		}

		if _, msgs := divergence(e, swapped, got.RuleID); len(msgs) == 0 {
			t.Errorf("%s: a record naming the losing rule passed", name)
		}

		if msgs := checkDivergence(v.name(), "no mechanism named", v.exampleCase, e, got); len(msgs) == 0 {
			t.Errorf("%s: a why without the mechanism passed", name)
		}

		if msgs := checkDivergence("example_01/row_01", v.Why, v.exampleCase, e, got); len(msgs) == 0 {
			t.Errorf("%s: an unregistered row passed", name)
		}
	}
}

// divergenceInput evaluates the main case of a vector and returns its merged policy and the
// record it is compared with.
func divergenceInput(t *testing.T, v exampleVector, cache docCache) (*Effective, schema.Decision) {
	t.Helper()

	builtin, err := cache.get(t, exampleLayer{File: builtinFile, Layer: LayerBuiltin})
	if err != nil {
		t.Fatal(err)
	}

	var docs []Source

	for _, l := range v.Layers {
		d, err := cache.get(t, l)
		if err != nil {
			t.Fatal(err)
		}

		docs = append(docs, Source{Doc: d, Team: l.Team})
	}

	rec, would, err := evaluateCase(v, v.exampleCase, builtin, docs)
	if err != nil {
		t.Fatal(err)
	}

	return mergeCase(v, v.exampleCase, builtin, docs), recordOf(v.exampleCase, rec, would)
}

// unreachable is the approval runtime's step when Control cannot be reached (guard-runtime
// §4.4 and the outcome table): an approver-routed ask is blocked under on_unreachable deny and
// asks the user under ask_self; any other value blocks. Other records are unchanged.
func unreachable(d schema.Decision) schema.Decision {
	if d.Decision != "ask" || d.Ask == nil || !strings.HasPrefix(d.Route, "approvers:") {
		return d
	}

	if d.Ask.OnUnreachable == "ask_self" {
		d.Route = "self"
		return d
	}

	d.Decision, d.Route = "blocked", ""

	return d
}

// TestExamplesCiteA12: acceptance criterion 2. Every row of the A.12 table of
// policy-language (read from the document) is cited as "A.12 (<row>)" by the why of a vector.
func TestExamplesCiteA12(t *testing.T) {
	rows := a12Rows(t)
	t.Logf("%d rows in the A.12 table", len(rows))

	for _, msg := range uncited(slices.Concat(readExampleVectors(t), secretVectors(t)), rows) {
		t.Error(msg)
	}
}

func TestExamplesCiteA12NegativeControl(t *testing.T) {
	// A citation of row 100 must not count as a citation of row 10.
	rows := a12Rows(t)
	const row = "5 · row 10"
	if !slices.Contains(rows, row) {
		t.Fatal("negative control requires the A.12 correction for Example 5 row 10")
	}
	vectors := slices.Concat(readExampleVectors(t), secretVectors(t))
	for i := range vectors {
		vectors[i].Why = strings.ReplaceAll(vectors[i].Why, "A.12 ("+row+")", "A.12 ("+row+"0)")
	}
	if msgs := uncited(vectors, rows); len(msgs) != 1 || !strings.Contains(msgs[0], row) {
		t.Fatalf("incorrect row citation: expected the missing %s correction, got %v", row, msgs)
	}
}

// uncited reports every A.12 row that no vector's why cites.
func uncited(vectors []exampleVector, rows []string) []string {
	var out []string

	for _, row := range rows {
		if !slices.ContainsFunc(vectors, func(v exampleVector) bool { return strings.Contains(v.Why, "A.12 ("+row+")") }) {
			out = append(out, fmt.Sprintf("A.12 row %q is cited by no vector", row))
		}
	}

	return out
}

// TestPolicyExamplesNegativeControl is the test of the test: each deliberately broken vector
// must give a failure line that names its example and row and the difference that was planted.
// The broken vectors include one built in Go (Example 7) and one whose main case is intact and
// whose further case ("also") is wrong. TestPolicyExamplesCoverageNegativeControl covers the
// set of rows.
func TestPolicyExamplesNegativeControl(t *testing.T) {
	vectors := slices.Concat(readExampleVectors(t), secretVectors(t))
	cache := docCache{}

	for _, tc := range []struct {
		name         string
		example, row int
		mutate       func(*exampleVector)
		want         string
	}{
		{"decision", 1, 1, func(v *exampleVector) { v.Decision = "blocked" }, "decision: want blocked, got "},
		// The uncorrected expectation of A.12.
		{"rule", 5, 5, func(v *exampleVector) { v.Rule = "org/agent-config-protected" }, "rule: want org/agent-config-protected, got "},
		{"route", 2, 1, func(v *exampleVector) { v.Route = "self" }, "route: want self, got "},
		{"unknown_check", 1, 2, func(v *exampleVector) { v.Check = "skip" }, `unknown check "skip"`},
		{"diagnostic_code", 8, 7, func(v *exampleVector) { v.Rule = "POL-E030" }, "expected diagnostic POL-E030, got "},
		{"no_why", 3, 1, func(v *exampleVector) { v.Why = "" }, "the vector gives no why"},
		// The rule does not match the action.
		{"table_rule", 3, 4, func(v *exampleVector) { v.TableRule = "org/un-no-privilege" }, "table rule org/un-no-privilege: not among the matched rules"},
		// The bare record is ask, the table says blocked.
		{"reachable", 2, 5, func(v *exampleVector) { v.ControlUnreachable = false }, "decision: want blocked, got ask"},
		// The fault row evaluated with its compiled policy: the failure record is not what the
		// policy gives, so the row tests the failure path.
		{"compiled_fault", 3, 10, func(v *exampleVector) { v.Check = "decide" }, "decision: want blocked, got auto"},
		{"secret_vector", 7, 2, func(v *exampleVector) { v.Decision = "auto" }, "decision: want auto, got ask"},
		{"also_case", 2, 1, func(v *exampleVector) {
			v.Also = slices.Clone(v.Also)
			v.Also[0].Decision = "rejected"
		}, "case 2 ("},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := slices.IndexFunc(vectors, func(v exampleVector) bool { return v.Example == tc.example && v.Row == tc.row })
			if i < 0 {
				t.Fatalf("no vector for example %d row %d", tc.example, tc.row)
			}

			v := vectors[i]
			if msgs := vectorFailures(t, v, cache); len(msgs) != 0 {
				t.Fatalf("the intact vector fails: %v", msgs)
			}

			tc.mutate(&v)

			msgs := vectorFailures(t, v, cache)
			prefix := fmt.Sprintf("example %d row %d: ", tc.example, tc.row)

			if !slices.ContainsFunc(msgs, func(m string) bool { return strings.HasPrefix(m, prefix) && strings.Contains(m, tc.want) }) {
				t.Errorf("no failure line starts with %q and holds %q: %q", prefix, tc.want, msgs)
			}
		})
	}
}

// TestPolicyExamplesCoverageNegativeControl: a set of vectors with a row dropped, repeated or
// out of the range of the tables gives exactly one message, which names the example and the
// row; so does a row of the A.12 table that no vector cites.
func TestPolicyExamplesCoverageNegativeControl(t *testing.T) {
	all, rows := slices.Concat(readExampleVectors(t), secretVectors(t)), exampleRows(t)
	if msgs := coverage(all, rows); len(msgs) != 0 {
		t.Fatalf("the intact set fails: %v", msgs)
	}

	const extra, missing = ": not a row of the tables, or a second vector for it", ": a row of the table without a vector"

	add := func(example, row int) []exampleVector {
		return append(slices.Clone(all), exampleVector{Example: example, Row: row})
	}

	for _, tc := range []struct {
		name    string
		vectors []exampleVector
		want    string
	}{
		{"dropped", all[1:], all[0].name() + missing},
		{"repeated", add(all[0].Example, all[0].Row), all[0].name() + extra},
		{"row_zero", add(1, 0), "example_01/row_00" + extra},
		{"row_past_the_table", add(1, rows[0]+1), fmt.Sprintf("example_01/row_%02d", rows[0]+1) + extra},
		{"example_zero", add(0, 1), "example_00/row_01" + extra},
		{"example_past_the_last", add(len(rows)+1, 1), "example_11/row_01" + extra},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if msgs := coverage(tc.vectors, rows); !slices.Equal(msgs, []string{tc.want}) {
				t.Errorf("want only %q, got %q", tc.want, msgs)
			}
		})
	}

	if msgs := uncited(all, append(a12Rows(t), "11 · row 1")); len(msgs) != 1 || !strings.Contains(msgs[0], "11 · row 1") {
		t.Errorf("an uncited A.12 row: %v", msgs)
	}
}

// The runtime projection must not hide an incorrect policy decision or route.
// These records are deliberately broken inputs to the row 5 comparator.
func TestPolicyExamplesUnreachableNegativeControl(t *testing.T) {
	c := exampleCase{
		Decision: "blocked", Rule: "org/push-protected-branch", Enforced: true,
		ControlUnreachable: true, OnUnreachable: "deny",
		BeforeUnreachable: &schema.Would{
			Decision: "ask", Route: "approvers:leads", RuleID: "org/push-protected-branch",
		},
	}
	for _, tc := range []struct {
		name, decision, route string
	}{
		{"premature_block", "blocked", ""},
		{"wrong_approvers", "ask", "approvers:platform"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := schema.Decision{
				Decision: tc.decision, Route: tc.route, RuleID: c.Rule, Enforced: true,
				Ask: &schema.AskOptions{OnUnreachable: "deny"},
			}
			if msgs := compareCase(c, d, schema.Decision{}); len(msgs) == 0 {
				t.Fatal("the runtime projection hid an incorrect evaluator record")
			}
		})
	}
}

// The blocked result alone cannot prove finality: strictest-wins can produce the
// same decision after a protective rule loses final. Keep these broken fixtures
// as negative controls of the conformance runner's fixture checks.
func TestPolicyExamplesBuiltinFinalityNegativeControl(t *testing.T) {
	vectors := readExampleVectors(t)
	for _, tc := range []struct {
		name, rule string
		remove     bool
	}{
		{"guard_write_not_final", "guard-files-write", false},
		{"secrets_read_not_final", "secrets-read", false},
		{"secrets_arguments_final", "secrets-in-args", false},
		{"guard_write_missing", "guard-files-write", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := docCache{}
			builtin, err := cache.get(t, exampleLayer{File: builtinFile, Layer: LayerBuiltin})
			if err != nil {
				t.Fatal(err)
			}

			index := slices.IndexFunc(builtin.Rules, func(r Rule) bool { return r.ID == tc.rule })
			if index < 0 {
				t.Fatalf("negative control requires builtin/%s", tc.rule)
			}
			if tc.remove {
				builtin.Rules = slices.Delete(builtin.Rules, index, index+1)
			} else {
				builtin.Rules[index].Final = !builtin.Rules[index].Final
			}

			// An unrelated action still has the expected decision. The runner
			// must reject the fixture independently of that action's outcome.
			if msgs := checkVector(t, vectors[0], cache); len(msgs) != 1 || !strings.Contains(msgs[0], "builtin/"+tc.rule+": fixture must contain") {
				t.Fatalf("broken built-in finality fixture: expected a diagnostic for %s, got %v", tc.rule, msgs)
			}
		})
	}
}
