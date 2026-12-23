// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// testRegistry knows one data list and one detector whose only parameter is
// mode.
func testRegistry() Registry {
	return Registry{
		Lists: []string{"known_list"},
		Detectors: map[string]func(map[string]any) error{
			"known_detector": func(params map[string]any) error {
				for key := range params {
					if key != "mode" {
						return errors.New("unknown parameter")
					}
				}
				return nil
			},
		},
	}
}

// validationErrors returns every *ValidationError in an error tree.
func validationErrors(err error) []*ValidationError {
	var out []*ValidationError
	var ve *ValidationError
	if errors.As(err, &ve) {
		out = append(out, ve)
	}
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		out = nil
		for _, e := range j.Unwrap() {
			out = append(out, validationErrors(e)...)
		}
	}
	return out
}

// loadCheckDirs maps each fixture directory under testdata/loadcheck to the
// check its files fail. A directory name is the check, with a suffix after
// "-" for a second way to fail it. Any other directory, hidden ones included,
// fails the test, so no fixture is ignored.
func loadCheckDirs(t *testing.T) map[string]Check {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join("testdata", "loadcheck"))
	if err != nil {
		t.Fatalf("read testdata/loadcheck: %v", err)
	}
	byName := map[string]Check{"detector": CheckDetector, "upload": CheckUpload}
	for _, c := range Checks() {
		byName[string(c)] = c
	}
	out := map[string]Check{}
	for _, e := range entries {
		if !e.IsDir() || e.Name() == "valid" {
			continue
		}
		name, _, _ := strings.Cut(e.Name(), "-")
		c, ok := byName[name]
		if !ok {
			t.Fatalf("testdata/loadcheck/%s names no check", e.Name())
		}
		out[e.Name()] = c
	}
	return out
}

// TestLoadTimeChecks loads one rule set per check of scan-engine §4.15;
// each is rejected as a whole, and every error names the file and that
// check, and nothing else.
func TestLoadTimeChecks(t *testing.T) {
	t.Parallel()
	dirs := loadCheckDirs(t)
	covered := map[Check]bool{}
	for _, dir := range slices.Sorted(maps.Keys(dirs)) {
		want := dirs[dir]
		covered[want] = true
		t.Run(dir, func(t *testing.T) {
			t.Parallel()
			plans, err := LoadPlans(os.DirFS(filepath.Join("testdata", "loadcheck", dir)), testRegistry())
			if err == nil || plans != nil {
				t.Fatalf("LoadPlans accepted the rule set (plans %d, error %v), want check %s", len(plans), err, want)
			}
			ves := validationErrors(err)
			if len(ves) == 0 {
				t.Fatalf("error %v holds no *ValidationError", err)
			}
			for _, ve := range ves {
				if ve.Check != want || ve.File == "" || !strings.Contains(ve.Error(), string(want)) || !strings.Contains(ve.Error(), ve.File) {
					t.Errorf("error %q (check %s, file %q), want check %s naming the file", ve.Error(), ve.Check, ve.File, want)
				}
			}
			t.Logf("rejected: %v", err)
		})
	}
	for _, c := range Checks() {
		if !covered[c] {
			t.Errorf("no fixture directory under testdata/loadcheck fails check %s", c)
		}
	}
}

// TestLoadTimeChecksAcceptValid is the positive control: a rule set that
// uses every checked construct correctly loads, in rule-id order.
func TestLoadTimeChecksAcceptValid(t *testing.T) {
	t.Parallel()
	plans, err := LoadPlans(os.DirFS(filepath.Join("testdata", "loadcheck", "valid")), testRegistry())
	if err != nil {
		t.Fatalf("LoadPlans: %v", err)
	}
	var got []string
	for _, p := range plans {
		got = append(got, p.Rule.ID)
	}
	if want := []string{"SCN-510", "SCN-511"}; !slices.Equal(got, want) {
		t.Errorf("rules = %v, want %v", got, want)
	}
}

// TestLoadTimeChecksMissingRegistry: without the registry the same valid set
// fails closed on its list and its detector.
func TestLoadTimeChecksMissingRegistry(t *testing.T) {
	t.Parallel()
	_, err := LoadPlans(os.DirFS(filepath.Join("testdata", "loadcheck", "valid")), Registry{})
	var checks []Check
	for _, ve := range validationErrors(err) {
		checks = append(checks, ve.Check)
	}
	slices.Sort(checks)
	if want := []Check{CheckDetector, CheckInList}; !slices.Equal(checks, want) {
		t.Errorf("checks = %v, want %v (error %v)", checks, want, err)
	}
}

// TestBuiltinRulesPassLoadTimeChecks: every built-in rule passes every check
// with the built-in registry. A built-in rule that fails a check fails this
// test, and NewRunner then returns no runner at all (TestRunnerNoPartialSet).
func TestBuiltinRulesPassLoadTimeChecks(t *testing.T) {
	t.Parallel()
	r, err := NewRunner(nil, BuiltinRegistry())
	if err != nil || r == nil {
		t.Fatalf("NewRunner over the built-in rules: %v", err)
	}
	plans, err := LoadPlans(nil, BuiltinRegistry())
	if err != nil || len(plans) == 0 {
		t.Fatalf("LoadPlans over the built-in rules: %d plans, %v", len(plans), err)
	}
}

// TestLoadTimeErrorsDoNotQuoteTheFile: an error names the file and the check
// but never the offending text (SEC-4).
func TestLoadTimeErrorsDoNotQuoteTheFile(t *testing.T) {
	t.Parallel()
	for _, dir := range []string{"re2_pattern", "in_list_exists", "template_field"} {
		_, err := LoadPlans(os.DirFS(filepath.Join("testdata", "loadcheck", dir)), testRegistry())
		for _, quoted := range []string{"(?=x)y", "unknown_list", "missing"} {
			if err != nil && strings.Contains(err.Error(), quoted) {
				t.Errorf("%s: the error quotes %q: %v", dir, quoted, err)
			}
		}
		if err == nil {
			t.Errorf("%s: accepted", dir)
		}
	}
}

// TestLoadTimeCheckTargetBlocks: the hundreds digit of an SCN id fixes the
// target (catalogue §1); a custom prefix is not checked.
func TestLoadTimeCheckTargetBlocks(t *testing.T) {
	t.Parallel()
	load := func(id, target, release string) error {
		r := strings.NewReplacer("SCN-999", id, "target: mcp", "target: "+target, "release: scan-0.1", "release: "+release)
		_, err := LoadPlans(fstest.MapFS{"r.yaml": {Data: []byte(r.Replace(string(ruleFile("match: {subject: {kind: mcp_server}}"))))}}, Registry{})
		return err
	}
	blocks := []string{"claude-code", "cursor", "codex", "copilot", "mcp", "gha", "repo"}
	for i, target := range blocks {
		id := fmt.Sprintf("SCN-%d01", i+1)
		if err := load(id, target, "scan-0.1"); err != nil {
			t.Errorf("%s with target %s: %v", id, target, err)
		}
		other := blocks[(i+1)%len(blocks)]
		var ve *ValidationError
		if err := load(id, other, "scan-0.1"); !errors.As(err, &ve) || ve.Check != CheckTarget {
			t.Errorf("%s with target %s: error %v, want check %s", id, other, err, CheckTarget)
		}
	}
	// SCN-641 to SCN-649 are the Bitbucket Pipelines family of block 6.
	var ve *ValidationError
	if err := load("SCN-642", "bitbucket-pipelines", "scan-0.2"); err != nil {
		t.Errorf("SCN-642 with target bitbucket-pipelines: %v", err)
	}
	// SCN-640 is outside the family and stays in the GitHub Actions block.
	if err := load("SCN-640", "gha", "scan-0.1"); err != nil {
		t.Errorf("SCN-640 with target gha: %v", err)
	}
	// SCN-621 to SCN-629 are the GitLab CI family of block 6.
	if err := load("SCN-622", "gitlab-ci", "scan-0.2"); err != nil {
		t.Errorf("SCN-622 with target gitlab-ci: %v", err)
	}
	if err := load("SCN-620", "gha", "scan-0.1"); err != nil {
		t.Errorf("SCN-620 with target gha: %v", err)
	}
	// SCN-631 to SCN-639 are the Azure Pipelines family of block 6.
	if err := load("SCN-632", "azure-pipelines", "scan-0.2"); err != nil {
		t.Errorf("SCN-632 with target azure-pipelines: %v", err)
	}
	if err := load("SCN-630", "gha", "scan-0.1"); err != nil {
		t.Errorf("SCN-630 with target gha: %v", err)
	}
	// SCN-651 to SCN-659 are the CircleCI family of block 6.
	if err := load("SCN-652", "circleci", "scan-0.2"); err != nil {
		t.Errorf("SCN-652 with target circleci: %v", err)
	}
	if err := load("SCN-650", "gha", "scan-0.1"); err != nil {
		t.Errorf("SCN-650 with target gha: %v", err)
	}
	// SCN-631 to SCN-639 are the Azure Pipelines family of block 6.
	if err := load("SCN-636", "azure-pipelines", "scan-0.2"); err != nil {
		t.Errorf("SCN-636 with target azure-pipelines: %v", err)
	}
	if err := load("SCN-630", "gha", "scan-0.1"); err != nil {
		t.Errorf("SCN-630 with target gha: %v", err)
	}
	for _, tc := range [][2]string{
		{"SCN-632", "gha"},
		{"SCN-602", "azure-pipelines"},
		{"SCN-630", "azure-pipelines"},
		{"SCN-652", "gha"},
		{"SCN-602", "circleci"},
		{"SCN-650", "circleci"},
		{"SCN-642", "circleci"},
		{"SCN-642", "gha"},
		{"SCN-602", "bitbucket-pipelines"},
		{"SCN-640", "bitbucket-pipelines"},
		{"SCN-621", "gha"},
		{"SCN-601", "gitlab-ci"},
		{"SCN-620", "gitlab-ci"},
		{"SCN-642", "gitlab-ci"},
		{"SCN-635", "gha"},
		{"SCN-605", "azure-pipelines"},
		{"SCN-630", "azure-pipelines"},
		{"SCN-645", "azure-pipelines"},
	} {
		if err := load(tc[0], tc[1], "scan-0.1"); !errors.As(err, &ve) || ve.Check != CheckTarget {
			t.Errorf("%s with target %s: error %v, want check %s", tc[0], tc[1], err, CheckTarget)
		}
	}
	for _, id := range []string{"SCN-001", "SCN-801", "SCN-999"} {
		if err := load(id, "mcp", "scan-0.1"); err == nil {
			t.Errorf("%s (no target block) was accepted", id)
		}
	}
	if err := load("ACME-101", "mcp", "custom"); err != nil {
		t.Errorf("custom rule ACME-101: %v", err)
	}
}

// loadBody loads one rule file made of header and body, with the header's
// severity line replaced by severity when that is not "".
func loadBody(severity, body string) error {
	doc := strings.Replace(string(ruleFile(body)), "SCN-999", "SCN-501", 1)
	if severity != "" {
		doc = strings.Replace(doc, "severity: {default: medium}", severity, 1)
	}
	_, err := LoadPlans(fstest.MapFS{"r.yaml": {Data: []byte(doc)}}, Registry{})
	return err
}

// checksOf returns the checks named by the validation errors of err.
func checksOf(err error) []Check {
	var out []Check
	for _, ve := range validationErrors(err) {
		out = append(out, ve.Check)
	}
	return out
}

// TestWalkConditionsCoversNestedFields guards walkConditions: the only
// fields of Condition that hold a condition are all_of, any_of, none_of,
// unit_has and unit_lacks, and the only one of UnitQuery is where. A new
// nested field fails this test until the walk visits it. An in_list inside
// each of them is checked.
func TestWalkConditionsCoversNestedFields(t *testing.T) {
	t.Parallel()
	nested := func(v any) []string {
		var out []string
		typ := reflect.TypeOf(v)
		for i := range typ.NumField() {
			ft := typ.Field(i).Type
			for ft.Kind() == reflect.Pointer || ft.Kind() == reflect.Slice || ft.Kind() == reflect.Map {
				ft = ft.Elem()
			}
			if ft == reflect.TypeFor[Condition]() || ft == reflect.TypeFor[UnitQuery]() {
				out = append(out, typ.Field(i).Name)
			}
		}
		return out
	}
	if got, want := nested(Condition{}), []string{"AllOf", "AnyOf", "NoneOf", "UnitHas", "UnitLacks"}; !slices.Equal(got, want) {
		t.Errorf("nested fields of Condition = %v, want %v: extend walkConditions", got, want)
	}
	if got, want := nested(UnitQuery{}), []string{"Where"}; !slices.Equal(got, want) {
		t.Errorf("nested fields of UnitQuery = %v, want %v: extend walkConditions", got, want)
	}
	const bad = "{path: /name, in_list: unknown_list}"
	for _, where := range []string{
		"{all_of: [" + bad + "]}", "{any_of: [" + bad + "]}", "{none_of: [" + bad + "]}",
		"{unit_has: {subject: {kind: hook}, where: " + bad + "}}",
		"{unit_lacks: {subject: {kind: hook}, where: {none_of: [" + bad + "]}}}",
	} {
		err := loadBody("", "match: {subject: {kind: mcp_server}, where: "+where+"}")
		if got := checksOf(err); !slices.Equal(got, []Check{CheckInList}) {
			t.Errorf("where %s: checks %v, want [%s] (error %v)", where, got, CheckInList, err)
		}
	}
}

// TestEvidenceCaptureMustBeBound: a capture counts for evidence_capture only
// where the evaluator binds it when the rule matches, in the lets and where
// of a selector outside none_of. A capture only in a severity case, in a
// none_of or in the where of a join is never bound for a hit.
func TestEvidenceCaptureMustBeBound(t *testing.T) {
	t.Parallel()
	const report = "\nreport: {message: a message, evidence: {f: {from: \"capture:cap\"}}}"
	const capture = "{path: /name, equals: x, capture: cap}"
	cases := []struct {
		name, severity, where string
		ok                    bool
	}{
		{"where", "", capture, true},
		{"any_of", "", "{any_of: [" + capture + ", {path: /name, equals: y}]}", true},
		{"all_of", "", "{all_of: [" + capture + "]}", true},
		{"none_of", "", "{none_of: [" + capture + "]}", false},
		{"none_of nested", "", "{none_of: [{all_of: [" + capture + ", {path: /x, equals: 1}]}]}", false},
		{"unit_has", "", "{unit_has: {subject: {kind: hook}, where: " + capture + "}}", false},
		{"unit_lacks", "", "{unit_lacks: {subject: {kind: hook}, where: " + capture + "}}", false},
		{"severity case", "severity: {default: medium, cases: [{id: named-x, when: " + capture + ", severity: high}]}", "{path: /name, equals: x}", false},
	}
	for _, c := range cases {
		err := loadBody(c.severity, "match: {subject: {kind: mcp_server}, where: "+c.where+"}"+report)
		got := checksOf(err)
		switch {
		case c.ok && err != nil:
			t.Errorf("%s: rejected: %v", c.name, err)
		case !c.ok && !slices.Equal(got, []Check{CheckCapture}):
			t.Errorf("%s: checks %v, want [%s] (error %v)", c.name, got, CheckCapture, err)
		}
	}
}

// TestCheckASI: checkRule itself refuses an empty asi, so the check does not
// depend on the schema alone; a schema fault at /asi that is not an empty
// list is a schema fault, not asi_non_empty.
func TestCheckASI(t *testing.T) {
	t.Parallel()
	if got := checkRule(&Rule{ID: "ACME-1"}, Registry{}); !slices.Equal(got, []Check{CheckASI}) {
		t.Errorf("checkRule with no asi = %v, want [%s]", got, CheckASI)
	}
	if err := loadBody("", "match: {subject: {kind: mcp_server}}"); err != nil {
		t.Fatalf("control: %v", err)
	}
	for _, asi := range []string{"[NOT-AN-ASI]", "[ASI02, ASI02]", "ASI02"} {
		doc := strings.NewReplacer("asi: [ASI02]", "asi: "+asi, "SCN-999", "SCN-501").Replace(string(ruleFile("match: {subject: {kind: mcp_server}}")))
		_, err := LoadPlans(fstest.MapFS{"r.yaml": {Data: []byte(doc)}}, Registry{})
		if got := checksOf(err); !slices.Equal(got, []Check{CheckSchema}) {
			t.Errorf("asi %s: checks %v, want [%s] (error %v)", asi, got, CheckSchema, err)
		}
	}
}

// TestUploadDefaultsToFalse: the upload check treats an absent upload as
// false, which holds only while the schema's default for evidence upload is
// false. This test reads that default from the published schema.
func TestUploadDefaultsToFalse(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "schemas", "rule-v1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	var defaults []any
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, child := range v {
				if m, ok := child.(map[string]any); ok && k == "upload" && m["type"] == "boolean" {
					defaults = append(defaults, m["default"])
				}
				walk(child)
			}
		case []any:
			for _, child := range v {
				walk(child)
			}
		}
	}
	walk(doc)
	if len(defaults) == 0 || slices.ContainsFunc(defaults, func(d any) bool { return d != false }) {
		t.Errorf("schema defaults of upload = %v, want false everywhere", defaults)
	}
}

// TestLoadPlansRefusesSkippedFiles: a rule file LoadPlans would not read
// (*.yml at the root) and a set with no rule file are errors, never an empty
// rule set that renders as no findings. Subdirectories hold co-located test
// cases (scan-engine §4.14) and are not rule files.
func TestLoadPlansRefusesSkippedFiles(t *testing.T) {
	t.Parallel()
	rule := &fstest.MapFile{Data: []byte(strings.Replace(string(ruleFile("match: {subject: {kind: mcp_server}}")), "SCN-999", "SCN-501", 1))}
	for name, fsys := range map[string]fstest.MapFS{
		"empty":       {},
		"readme only": {"README.md": {Data: []byte("# rules\n")}},
		"yml":         {"a.yaml": rule, "b.yml": rule},
		"yml only":    {"b.yml": rule},
	} {
		if plans, err := LoadPlans(fsys, Registry{}); err == nil || plans != nil {
			t.Errorf("%s: LoadPlans = %d plans, %v; want an error", name, len(plans), err)
		}
		if r, err := NewRunner(fsys, Registry{}); err == nil || r != nil {
			t.Errorf("%s: NewRunner = %v, %v; want no runner", name, r, err)
		}
	}
	fsys := fstest.MapFS{"a.yaml": rule, "a.tests/tp-1-case/tree/x.yaml": {Data: []byte("x: 1\n")}, "README.md": {Data: []byte("#\n")}}
	if plans, err := LoadPlans(fsys, Registry{}); err != nil || len(plans) != 1 {
		t.Errorf("rule with test cases: %d plans, %v; want one", len(plans), err)
	}
}

// TestBuiltinRuleFilesAllEmbedded: every rule file in the rules directory is
// embedded and loaded; a built-in rule named *.yml, outside SCN-*.yaml or in
// a subdirectory would otherwise be skipped without an error (acceptance criterion 5).
func TestBuiltinRuleFilesAllEmbedded(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir(filepath.Join("..", "..", "..", "rules"))
	if err != nil {
		t.Fatal(err)
	}
	files := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() {
			if name != "data" && !strings.HasSuffix(name, ".tests") {
				t.Errorf("rules/%s is neither the data lists nor test cases: a rule file in it is not embedded", name)
			}
			continue
		}
		if name == "README.md" || strings.HasSuffix(name, ".go") {
			continue
		}
		if !strings.HasPrefix(name, "SCN-") || !strings.HasSuffix(name, ".yaml") {
			t.Errorf("rules/%s is not embedded: built-in rule files are SCN-nnn.yaml", name)
			continue
		}
		files++
	}
	plans, err := LoadPlans(nil, BuiltinRegistry())
	if err != nil || len(plans) != files {
		t.Errorf("LoadPlans: %d plans, %v; want %d, one per rule file", len(plans), err, files)
	}
}
