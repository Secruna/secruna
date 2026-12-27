// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/schema"
	builtin "github.com/secruna/secruna/rules"
)

// TestMain checks the process before any test can request rules. This also
// runs with -run '^$', so eager loads in init or package variables fail.
func TestMain(m *testing.M) {
	if n, _ := LoadCounts(); n != 0 {
		_, _ = fmt.Fprintf(os.Stderr, "rules loaded before tests: %d; want 0\n", n)
		os.Exit(1)
	}

	os.Exit(m.Run())
}

// TestCatalogueLoadCounting ensures the startup check observes loads even
// when code bypasses Catalogue.Rules. It must run without parallel tests.
func TestCatalogueLoadCounting(t *testing.T) {
	before, _ := LoadCounts()
	if _, err := loadAll(builtin.Files); err != nil {
		t.Fatal(err)
	}

	if after, _ := LoadCounts(); after != before+1 {
		t.Fatalf("direct load count delta = %d; want 1", after-before)
	}
}

// TestLoadBuiltin loads the embedded rules and prints the identity of each.
// A built-in rule that does not validate fails here, not in a run.
func TestLoadBuiltin(t *testing.T) {
	t.Parallel()

	var c Catalogue

	got, err := c.Rules()
	if err != nil {
		t.Fatalf("built-in rules do not load: %v", err)
	}

	var scn501 *Rule

	for _, r := range got {
		t.Logf("id=%s version=%d target=%s asi=%v", r.ID, r.Version, r.Target, r.ASI)

		if r.ID == "SCN-501" {
			scn501 = r
		}
	}

	if scn501 == nil {
		t.Fatalf("SCN-501 not among %d built-in rules", len(got))
	}

	if scn501.Version != 1 || scn501.Target != "mcp" || !slices.Equal(scn501.ASI, []string{"ASI03"}) {
		t.Fatalf("SCN-501 = version %d, target %q, asi %q; want 1, mcp, [ASI03]", scn501.Version, scn501.Target, scn501.ASI)
	}

	if len(got) > 1 && !slices.IsSortedFunc(got, func(a, b *Rule) int { return strings.Compare(a.ID, b.ID) }) {
		t.Fatal("built-in rules are not sorted by id")
	}
}

// TestBuiltinIsTheWorkedExample proves that rules/SCN-501.yaml is the worked
// example of scan-engine §4.2, not a re-derivation.
func TestBuiltinIsTheWorkedExample(t *testing.T) {
	t.Parallel()

	shipped, err := fs.ReadFile(builtin.Files, "SCN-501.yaml")
	if err != nil {
		t.Fatal(err)
	}

	example := readFile(t, filepath.Join("testdata", "examples", "SCN-501.yaml"))

	if a, b := canonical(t, shipped), canonical(t, example); !bytes.Equal(a, b) {
		t.Fatalf("rules/SCN-501.yaml differs from the worked example:\n%s\n%s", a, b)
	}

	original, err := Parse(readFile(t, filepath.Join(workedExamplesDir(), "SCN-501.yaml")))
	if err != nil {
		t.Fatal(err)
	}

	current, err := Parse(shipped)
	if err != nil {
		t.Fatal(err)
	}

	// Later changes append co-located cases to the shipped rule. All original
	// cases and all other fields must still equal the architecture example.
	if len(current.Tests) < len(original.Tests) {
		t.Fatal("shipped rule removed original test cases")
	}

	current.Tests = current.Tests[:len(original.Tests)]
	if diff := cmp.Diff(original, current); diff != "" {
		t.Fatalf("shipped rule differs from original example (-original +shipped):\n%s", diff)
	}
}

// TestParseRejects covers invalid rule files: each is refused with no rule,
// and schema faults name the JSON pointer and keyword of the fault (SEC-9).
func TestParseRejects(t *testing.T) {
	t.Parallel()

	valid := string(readFile(t, filepath.Join("testdata", "examples", "SCN-501.yaml")))

	edit := func(old, repl string) []byte {
		if !strings.Contains(valid, old) {
			t.Fatalf("fixture edit: %q not in SCN-501.yaml", old)
		}

		return []byte(strings.Replace(valid, old, repl, 1))
	}

	tests := []struct {
		name    string
		in      []byte
		problem *schema.Problem // expected among the problems, when the fault is a schema fault
		detail  string          // text of the diagnostic: a required member pointer or a line
		wantErr error
	}{
		{
			name:    "unknown top-level key",
			in:      edit("version: 1\n", "version: 1\ncolour: red\n"),
			problem: &schema.Problem{Pointer: "/colour", Keyword: "additionalProperties"},
			detail:  "at line 6:",
		},
		{
			name:    "missing asi",
			in:      edit("asi: [ASI03]\n", ""),
			problem: &schema.Problem{Pointer: "", Keyword: "required"},
			detail:  "/asi (required)",
		},
		{
			name:    "missing version",
			in:      edit("version: 1\n", ""),
			problem: &schema.Problem{Pointer: "", Keyword: "required"},
			detail:  "/version (required)",
		},
		{
			name:    "unknown nested key",
			in:      edit("  location: value\n", "  location: value\n  colour: red\n"),
			problem: &schema.Problem{Pointer: "/report/colour", Keyword: "additionalProperties"},
		},
		{
			name:    "empty clause",
			in:      edit("      - { value: \"\", type: string }\n      - { value: \"\", secret: true }\n", "      []\n"),
			problem: &schema.Problem{Pointer: "/match/where/all_of", Keyword: "minItems"},
		},
		{name: "empty", in: nil, wantErr: ErrNotYAML},
		{name: "not yaml", in: []byte("id: [unclosed\n"), wantErr: ErrNotYAML},
		{name: "two documents", in: []byte(valid + "---\nid: SCN-502\n"), wantErr: ErrNotYAML},
		{name: "non-string key", in: []byte("1: one\n"), wantErr: ErrNotYAML},
		{name: "duplicate key", in: []byte("id: SCN-501\n" + valid), wantErr: ErrNotYAML},
		{name: "too large", in: bytes.Repeat([]byte("#"), MaxRuleSize+1), wantErr: ErrTooLarge},
		{name: "too deep", in: []byte("a: " + strings.Repeat("[", maxRuleDepth) + strings.Repeat("]", maxRuleDepth)), wantErr: ErrTooDeep},
		{name: "alias of itself", in: []byte("a: &a [*a]\n"), wantErr: ErrTooDeep},
		{
			name:    "aliased text expands beyond the limit",
			in:      []byte("a: &a " + strings.Repeat("x", 32<<10) + "\nb: [" + strings.Repeat("*a,", 64) + "]\n"),
			wantErr: ErrTooLarge,
		},
		{
			name:    "nested aliases expand beyond the limit",
			in:      aliasBomb(),
			wantErr: ErrTooLarge,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r, err := Parse(tc.in)
			if err == nil || r != nil {
				t.Fatalf("Parse = %v, %v; want no rule and an error", r, err)
			}

			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}

			if tc.problem == nil {
				return
			}

			var verr *schema.ValidationError
			if !errors.As(err, &verr) {
				t.Fatalf("error = %v, want a *schema.ValidationError", err)
			}

			if !slices.Contains(verr.Problems, *tc.problem) {
				t.Fatalf("problems = %v, want %v among them", verr.Problems, *tc.problem)
			}

			if tc.detail != "" && !strings.Contains(err.Error(), tc.detail) {
				t.Fatalf("error = %v, want diagnostic naming %s", err, tc.detail)
			}

			t.Logf("rejected: %v", err)
		})
	}
}

// aliasBomb is a small document of 9 levels, each ten aliases of the one below:
// 10^9 nodes when expanded.
func aliasBomb() []byte {
	var sb strings.Builder
	sb.WriteString("l0: &l0 x\n")
	for i := 1; i <= 9; i++ {
		_, _ = fmt.Fprintf(&sb, "l%d: &l%d [%s]\n", i, i, strings.Repeat(fmt.Sprintf("*l%d,", i-1), 10))
	}

	return []byte(sb.String())
}

// TestParseLimitsAdmitRules: the limits on depth and expansion refuse no rule
// that is within MaxRuleSize and holds no excessive alias.
func TestParseLimitsAdmitRules(t *testing.T) {
	t.Parallel()

	valid := string(readFile(t, filepath.Join("testdata", "examples", "SCN-501.yaml")))

	aliased := strings.Replace(valid, "server: { from: \"path:/name\", upload: true }", "server: &e { from: \"path:/name\", upload: true }\n    again: *e", 1)

	r, err := Parse([]byte(aliased))
	if err != nil {
		t.Fatalf("a rule with a few aliases: %v", err)
	}

	if diff := cmp.Diff(r.Report.Evidence["server"], r.Report.Evidence["again"]); diff != "" {
		t.Fatalf("aliased evidence (-anchor +alias):\n%s", diff)
	}

	// Many short nodes, no alias.
	dense := []byte("a: [" + strings.Repeat("a,", (MaxRuleSize-8)/2) + "]\n")
	if _, err := toJSON(dense); err != nil {
		t.Fatalf("a file within MaxRuleSize and without an alias: %v", err)
	}
}

// TestParseFaultLines: a schema fault names the line of the faulty member of
// the YAML file, also below lists and aliases; a fault of the whole document
// has no line. No line depends on the order of the problems.
func TestParseFaultLines(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, in, want string }{
		{"two members", "schema: secruna.rule/v1\n\nid: 7\n# note\nversion: x\n", "at line 3, 5: "},
		{"list item", "asi:\n  - ASI01\n  - 7\n", "at line 3: "},
		{"escaped key", "id: SCN-501\n\"a/b~c\": 1\n", "at line 2: "},
		{"inside an alias", "tags: &t\n  - 7\nasi: *t\n", "at line 2: "},
	} {
		_, err := Parse([]byte(tc.in))

		var verr *schema.ValidationError
		if !errors.As(err, &verr) {
			t.Fatalf("%s: error = %v, want a schema fault", tc.name, err)
		}

		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q in it", tc.name, err, tc.want)
		}
	}

	valid := string(readFile(t, filepath.Join("testdata", "examples", "SCN-501.yaml")))
	if _, err := Parse([]byte(strings.Replace(valid, "asi: [ASI03]\n", "", 1))); err == nil || strings.Contains(err.Error(), "at line") {
		t.Errorf("missing member: error = %v, want a fault without a line", err)
	}
}

// TestCatalogueIDIsFileName: a built-in rule whose id differs from its file
// name fails the whole load, so that two files cannot hold one id.
func TestCatalogueIDIsFileName(t *testing.T) {
	t.Parallel()

	src := readFile(t, filepath.Join("testdata", "examples", "SCN-501.yaml"))
	c := &Catalogue{fsys: fstest.MapFS{"SCN-501.yaml": {Data: src}, "SCN-502.yaml": {Data: src}}}

	got, err := c.Rules()
	if !errors.Is(err, errFileName) || got != nil {
		t.Fatalf("Rules = %d rules, %v; want none and %v", len(got), err, errFileName)
	}

	if !strings.Contains(err.Error(), "SCN-502.yaml") {
		t.Fatalf("error %q does not name the file", err)
	}
}

// TestExamplesRoundTrip proves that the worked-example rules load into the Go
// types without loss: the rule re-marshalled is the same canonical JSON as
// original architecture file converted from YAML. Missing documentation
// links fail the test; fixture copies cannot substitute for the originals.
func TestExamplesRoundTrip(t *testing.T) {
	t.Parallel()

	paths, err := filepath.Glob(filepath.Join(workedExamplesDir(), "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	if len(paths) < 4 {
		t.Fatalf("found %d example rules, want the 4 of scan-engine.md §4.2", len(paths))
	}

	for _, p := range paths {
		t.Run(filepath.Base(p), func(t *testing.T) {
			t.Parallel()

			in := readFile(t, p)

			r, err := Parse(in)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}

			got, err := canon.Marshal(r)
			if err != nil {
				t.Fatalf("canon.Marshal: %v", err)
			}

			if want := canonical(t, in); !bytes.Equal(got, want) {
				t.Fatalf("round trip lost data:\n got %s\nwant %s", got, want)
			}
		})
	}
}

// TestCatalogueIsLazy proves that a catalogue reads and holds nothing until
// Rules is called, and reads its files exactly once.
func TestCatalogueIsLazy(t *testing.T) {
	t.Parallel()

	src := readFile(t, filepath.Join("testdata", "examples", "SCN-501.yaml"))
	fsys := &countingFS{fs: fstest.MapFS{"SCN-501.yaml": {Data: src}}}
	c := &Catalogue{fsys: fsys}

	if n := fsys.opens.Load(); n != 0 || c.rules != nil {
		t.Fatalf("before Rules: %d opens, rules %v; want none", n, c.rules)
	}

	for range 3 {
		got, err := c.Rules()
		if err != nil || len(got) != 1 {
			t.Fatalf("Rules = %d rules, %v; want 1, nil", len(got), err)
		}
	}

	if n := fsys.opens.Load(); n == 0 || n > 2 {
		t.Fatalf("opens after three calls = %d, want the reads of one load", n)
	}
}

// TestCatalogueNeverAskedAllocatesNothing checks zero-value construction.
// TestMain separately detects loading during package initialization.
// It is not parallel: AllocsPerRun refuses parallel tests.
func TestCatalogueNeverAskedAllocatesNothing(t *testing.T) {
	fsys := &countingFS{fs: fstest.MapFS{}}

	allocs := testing.AllocsPerRun(100, func() {
		c := Catalogue{fsys: fsys}
		if c.rules != nil || c.err != nil {
			t.Fatal("a new catalogue holds rules")
		}
	})

	if allocs != 0 || fsys.opens.Load() != 0 {
		t.Fatalf("a catalogue never asked: %v allocations, %d opens; want 0, 0", allocs, fsys.opens.Load())
	}
}

// TestCatalogueFailsClosed proves that one invalid file fails the whole load:
// no partial rule set is returned.
func TestCatalogueFailsClosed(t *testing.T) {
	t.Parallel()

	src := readFile(t, filepath.Join("testdata", "examples", "SCN-501.yaml"))
	c := &Catalogue{fsys: fstest.MapFS{
		"SCN-501.yaml": {Data: src},
		"SCN-999.yaml": {Data: []byte("schema: secruna.rule/v1\nid: SCN-999\n")},
	}}

	got, err := c.Rules()
	if err == nil || got != nil {
		t.Fatalf("Rules = %d rules, %v; want none and an error", len(got), err)
	}

	if !strings.Contains(err.Error(), "SCN-999.yaml") {
		t.Fatalf("error %q does not name the file", err)
	}
}

// TestCatalogueSkipsLaterRelease: Rules returns only the rules of the build
// release and of earlier ones; All returns every file whatever its release.
// A rule of Guard v0.1 stays out of a Scan v0.1 build.
func TestCatalogueSkipsLaterRelease(t *testing.T) {
	t.Parallel()

	src := readFile(t, filepath.Join("testdata", "examples", "SCN-501.yaml"))
	later := func(id, release string) []byte {
		out := bytes.Replace(src, []byte("id: SCN-501\n"), []byte("id: "+id+"\n"), 1)
		return bytes.Replace(out, []byte("release: scan-0.1\n"), []byte("release: "+release+"\n"), 1)
	}
	c := &Catalogue{fsys: fstest.MapFS{
		"SCN-501.yaml": {Data: src},
		"SCN-901.yaml": {Data: later("SCN-901", "guard-0.1")},
		"SCN-902.yaml": {Data: later("SCN-902", "scan-0.2")},
	}}

	ids := func(set []*Rule) []string {
		out := []string{}
		for _, r := range set {
			out = append(out, r.ID)
		}
		return out
	}

	if BuildRelease != "scan-0.1" {
		t.Fatalf("BuildRelease = %q, want scan-0.1 until the Guard v0.1 release", BuildRelease)
	}

	active, err := c.Rules()
	if err != nil {
		t.Fatalf("Rules: %v", err)
	}
	if diff := cmp.Diff([]string{"SCN-501"}, ids(active)); diff != "" {
		t.Errorf("Rules in a %s build (-want +got):\n%s", BuildRelease, diff)
	}

	all, err := c.All()
	if err != nil {
		t.Fatalf("All: %v", err)
	}
	if diff := cmp.Diff([]string{"SCN-501", "SCN-901", "SCN-902"}, ids(all)); diff != "" {
		t.Errorf("All (-want +got):\n%s", diff)
	}
}

// TestInBuild: the release order of overview §9 (Scan v0.1, Scan v0.2,
// Guard v0.1); an unknown or custom release is an error, never active.
func TestInBuild(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		rel, build string
		want, err  bool
	}{
		{"scan-0.1", "scan-0.1", true, false},
		{"scan-0.2", "scan-0.1", false, false},
		{"guard-0.1", "scan-0.1", false, false},
		{"scan-0.1", "guard-0.1", true, false},
		{"scan-0.2", "guard-0.1", true, false},
		{"guard-0.1", "scan-0.2", false, false},
		{"custom", "scan-0.1", false, true},
		{"", "scan-0.1", false, true},
		{"scan-0.1", "scan-9.9", false, true},
	} {
		got, err := InBuild(tc.rel, tc.build)
		if got != tc.want || (err != nil) != tc.err {
			t.Errorf("InBuild(%q, %q) = %v, %v; want %v, error %v", tc.rel, tc.build, got, err, tc.want, tc.err)
		}
	}
}

// countingFS counts the files opened through it.
type countingFS struct {
	fs    fs.FS
	opens atomic.Int64
}

func (c *countingFS) Open(name string) (fs.File, error) {
	c.opens.Add(1)

	return c.fs.Open(name)
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return b
}

// canonical converts a YAML rule file to canonical JSON (RFC 8785).
func canonical(t *testing.T, yamlDoc []byte) []byte {
	t.Helper()

	j, err := toJSON(yamlDoc)
	if err != nil {
		t.Fatalf("toJSON: %v", err)
	}

	c, err := canon.Transform(j)
	if err != nil {
		t.Fatalf("canon.Transform: %v", err)
	}

	return c
}

func workedExamplesDir() string {
	return filepath.Join("..", "..", "..", "docs", "examples", "scan", "rules")
}

// TestBuiltinRoundTrip extends the lossless proof of TestExamplesRoundTrip to
// every embedded rule file, not only the worked examples.
func TestBuiltinRoundTrip(t *testing.T) {
	t.Parallel()

	names, err := fs.Glob(builtin.Files, "SCN-*.yaml")
	if err != nil || len(names) == 0 {
		t.Fatalf("embedded rules: %v, %d files", err, len(names))
	}

	for _, name := range names {
		in, err := fs.ReadFile(builtin.Files, name)
		if err != nil {
			t.Fatal(err)
		}

		r, err := Parse(in)
		if err != nil {
			t.Fatalf("%s: Parse: %v", name, err)
		}

		got, err := canon.Marshal(r)
		if err != nil {
			t.Fatalf("%s: canon.Marshal: %v", name, err)
		}

		if want := canonical(t, in); !bytes.Equal(got, want) {
			t.Errorf("%s: round trip lost data:\n got %s\nwant %s", name, got, want)
		}
	}
}

// TestOmittedZeroValuesAreInvalid proves that omitempty cannot drop a valid
// value: for every member that the types omit when zero (false, "" or 0), the
// zero value itself is refused by secruna.rule/v1, so a valid rule never holds
// it and the re-marshalled rule never loses it.
func TestOmittedZeroValuesAreInvalid(t *testing.T) {
	t.Parallel()

	valid := string(readFile(t, filepath.Join("testdata", "examples", "SCN-501.yaml")))

	const where = `{ value: "", type: string }`

	tests := []struct{ name, old, repl string }{
		{"status", "release: scan-0.1\n", "release: scan-0.1\nstatus: \"\"\n"},
		{"managed_scope", "managed_scope: keep", `managed_scope: ""`},
		{"each_key false", where, `{ each_key: false, type: string }`},
		{"config empty", where, `{ config: "", type: string }`},
		{"scan empty", where, `{ scan: "", type: string }`},
		{"capture empty", where, `{ value: "", type: string, capture: "" }`},
		{"transform empty", where, `{ value: "", type: string, transform: "" }`},
		{"let empty", where, `{ let: "", type: string }`},
		{"severity case empty", "      severity: critical\n", "      severity: \"\"\n"},
		{"raise zero", "  managed_scope: keep", "  managed_scope: keep\n  combined_with: [{ rule: SCN-502, within: unit, raise: 0 }]"},
		{"location empty", "  location: value\n", "  location: \"\"\n"},
		{"aggregate empty", "  location: value\n", "  location: value\n  aggregate: \"\"\n"},
		{"fn empty", "fn: dotted", `fn: ""`},
		{"max_length zero", "fn: dotted,", "fn: dotted, max_length: 0,"},
		{"detector empty", "report:\n", "  detector: \"\"\nreport:\n"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if !strings.Contains(valid, tc.old) {
				t.Fatalf("fixture edit: %q not in SCN-501.yaml", tc.old)
			}

			r, err := Parse([]byte(strings.Replace(valid, tc.old, tc.repl, 1)))

			var verr *schema.ValidationError
			if r != nil || !errors.As(err, &verr) {
				t.Fatalf("Parse = %v, %v; want no rule and a schema fault", r, err)
			}
		})
	}
}

// ruleDefaults is the part of secruna.rule/v1 that declares the defaults of
// members a rule may omit.
type ruleDefaults struct {
	Properties struct {
		Status struct{ Default string } `json:"status"`
	} `json:"properties"`
	Defs struct {
		Severity struct {
			Properties struct {
				ManagedScope struct{ Default string } `json:"managed_scope"`
			} `json:"properties"`
		} `json:"severity"`
		Report struct {
			Properties struct {
				Location  struct{ Default string } `json:"location"`
				Aggregate struct{ Default string } `json:"aggregate"`
			} `json:"properties"`
		} `json:"report"`
		Evidence struct {
			Properties struct {
				Fn     struct{ Default string } `json:"fn"`
				Upload struct{ Default *bool }  `json:"upload"`
			} `json:"properties"`
		} `json:"evidence_expr"`
		Predicate struct {
			Properties struct {
				Every struct{ Default *bool } `json:"every"`
			} `json:"properties"`
		} `json:"predicate"`
	} `json:"$defs"`
}

// TestSchemaDefaults proves that the accessors of the members a rule may omit
// return the default that the embedded secruna.rule/v1 declares, and return an
// explicit value unchanged.
func TestSchemaDefaults(t *testing.T) {
	t.Parallel()

	src, ok := schema.Source(schema.RuleV1)
	if !ok {
		t.Fatal("rule-v1 schema not embedded")
	}

	var doc ruleDefaults
	if err := json.Unmarshal(src, &doc); err != nil {
		t.Fatal(err)
	}

	d := doc.Defs
	if d.Evidence.Properties.Upload.Default == nil || d.Predicate.Properties.Every.Default == nil {
		t.Fatal("schema declares no default for upload or every")
	}

	yes := true
	zero := Rule{}
	explicit := Rule{
		Status:   "deprecated",
		Severity: Severity{ManagedScope: "keep"},
		Report:   Report{Location: "subject", Aggregate: "unit"},
	}

	got := []any{
		zero.StatusOrDefault(), zero.Severity.ManagedScopeOrDefault(),
		zero.Report.LocationOrDefault(), zero.Report.AggregateOrDefault(),
		Evidence{}.FnOrDefault(), Evidence{}.UploadOrDefault(), Condition{}.EveryOrDefault(),
		explicit.StatusOrDefault(), explicit.Severity.ManagedScopeOrDefault(),
		explicit.Report.LocationOrDefault(), explicit.Report.AggregateOrDefault(),
		Evidence{Fn: "sha256"}.FnOrDefault(), Evidence{Upload: &yes}.UploadOrDefault(),
		Condition{Every: &yes}.EveryOrDefault(),
	}

	want := []any{
		doc.Properties.Status.Default, d.Severity.Properties.ManagedScope.Default,
		d.Report.Properties.Location.Default, d.Report.Properties.Aggregate.Default,
		d.Evidence.Properties.Fn.Default, *d.Evidence.Properties.Upload.Default,
		*d.Predicate.Properties.Every.Default,
		"deprecated", "keep", "subject", "unit", "sha256", true, true,
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("defaults (-schema +accessors):\n%s", diff)
	}
}

// listVersionMention is "<data list> version <n>" in a rule's text.
var listVersionMention = regexp.MustCompile(`\b([a-z][a-z0-9_]*) version ([0-9]+)\b`)

// TestRuleTextListVersions: a built-in rule whose description names the
// version of a data list names the version the embedded list has, so
// bumping the list without the rule text fails here. SCN-107 must name the
// version of claude_helper_keys.
func TestRuleTextListVersions(t *testing.T) {
	t.Parallel()
	lists, err := BuiltinDataLists()
	if err != nil {
		t.Fatal(err)
	}
	names, err := fs.Glob(builtin.Files, "SCN-*.yaml")
	if err != nil || len(names) == 0 {
		t.Fatalf("embedded rules: %v, %d files", err, len(names))
	}
	mentioned := map[string][]string{}
	for _, name := range names {
		in, err := fs.ReadFile(builtin.Files, name)
		if err != nil {
			t.Fatal(err)
		}
		r, err := Parse(in)
		if err != nil {
			t.Fatalf("%s: Parse: %v", name, err)
		}
		d := r.Description
		for _, m := range listVersionMention.FindAllStringSubmatch(d.Checks+"\n"+d.Rationale+"\n"+d.FalsePositives, -1) {
			l := lists[m[1]]
			if l == nil {
				continue
			}
			mentioned[r.ID] = append(mentioned[r.ID], m[1])
			if want := fmt.Sprint(l.Version); m[2] != want {
				t.Errorf("%s: description names %s version %s, the embedded list is version %s", r.ID, m[1], m[2], want)
			}
		}
	}
	if !slices.Contains(mentioned["SCN-107"], "claude_helper_keys") {
		t.Errorf("SCN-107 description names no claude_helper_keys version (mentions: %v)", mentioned["SCN-107"])
	}
}

// TestCatalogueErrorNamesFirstFile: with several invalid files the error
// always names the first in file-name order, however the parses interleave.
func TestCatalogueErrorNamesFirstFile(t *testing.T) {
	t.Parallel()

	src := readFile(t, filepath.Join("testdata", "examples", "SCN-501.yaml"))
	bad := []byte("schema: secruna.rule/v1\nid: SCN-999\n")
	fsys := fstest.MapFS{"SCN-501.yaml": {Data: src}}
	for i := 990; i < 999; i++ {
		fsys[fmt.Sprintf("SCN-%d.yaml", i)] = &fstest.MapFile{Data: bad}
	}

	for range 20 {
		got, err := loadAll(fsys)
		if err == nil || got != nil {
			t.Fatalf("loadAll = %d rules, %v; want none and an error", len(got), err)
		}
		if !strings.HasPrefix(err.Error(), "rules: SCN-990.yaml:") {
			t.Fatalf("error %q does not name the first invalid file", err)
		}
	}
}
