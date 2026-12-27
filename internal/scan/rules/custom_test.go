// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/schema"
)

// customRule is a valid custom rule that flags an MCP server whose name
// starts with "internal-". Replacements change one line of it.
const customRule = `schema: secruna.rule/v1
id: ACME-001
version: 1
title: Internal MCP server configured
target: mcp
priority: should
release: custom
asi: [ASI04]
confidence: high
severity:
  default: medium
description:
  checks: "MCP servers whose name marks them as internal."
  rationale: "Internal servers belong in the managed configuration."
  false_positives: "A public server whose name starts with internal-."
remediation: "Remove the internal server from the repository configuration."
references:
  - { title: "MCP server configuration", url: "https://example.com/mcp", kind: vendor }
match:
  subject: { kind: mcp_server }
  where: { path: /name, matches: "^internal-" }
report:
  message: "MCP server {{server}} is internal."
  location: subject
  evidence:
    server: { from: "path:/name", upload: true }
`

// custom returns customRule with each old line replaced by its new line.
func custom(t testing.TB, pairs ...string) []byte {
	t.Helper()
	s := customRule
	for i := 0; i+1 < len(pairs); i += 2 {
		if !strings.Contains(s, pairs[i]) {
			t.Fatalf("fixture has no %q", pairs[i])
		}
		s = strings.Replace(s, pairs[i], pairs[i+1], 1)
	}
	return []byte(s)
}

func mapFS(files map[string][]byte) fstest.MapFS {
	fsys := fstest.MapFS{}
	for name, data := range files {
		fsys[name] = &fstest.MapFile{Data: data}
	}
	return fsys
}

func builtinSet(t testing.TB) []*Rule {
	t.Helper()
	var c Catalogue
	set, err := c.Rules()
	if err != nil {
		t.Fatalf("built-in rules: %v", err)
	}
	return set
}

// TestLoadCustomValid: a valid custom rule loads with release custom; files
// that are not *.yaml at the root, and the co-located test directories, are
// not read; a custom rule may name a built-in data list.
func TestLoadCustomValid(t *testing.T) {
	fsys := mapFS(map[string][]byte{
		".secruna/rules/ACME-001.yaml":                       custom(t),
		".secruna/rules/ACME-002.yaml":                       custom(t, "ACME-001", "ACME-002", `where: { path: /name, matches: "^internal-" }`, `where: { path: /command_base, in_list: package_runners }`),
		".secruna/rules/README.md":                           []byte("not a rule"),
		".secruna/rules/ACME-001.tests/tp-1/expected.json":   []byte("[]"),
		".secruna/rules/ACME-001.tests/tp-1/tree/dot-x.yaml": []byte("not: [a rule"),
	})
	got, err := LoadCustom(fsys, ".secruna/rules", builtinSet(t), BuiltinRegistry())
	if err != nil {
		t.Fatalf("LoadCustom: %v", err)
	}
	var ids []string
	for _, r := range got {
		ids = append(ids, r.ID+" "+r.Release)
	}
	if diff := cmp.Diff([]string{"ACME-001 custom", "ACME-002 custom"}, ids); diff != "" {
		t.Errorf("rules (-want +got):\n%s", diff)
	}
}

// TestLoadCustomAbsent: no custom directory is no custom rule, not an error.
func TestLoadCustomAbsent(t *testing.T) {
	got, err := LoadCustom(fstest.MapFS{}, ".secruna/rules", nil, BuiltinRegistry())
	if err != nil || len(got) != 0 {
		t.Fatalf("LoadCustom = %v, %v; want no rule and no error", got, err)
	}
}

// TestLoadCustomRejects: each fault refuses the whole set with a
// *ValidationError that names the file and the check (rule_invalid).
func TestLoadCustomRejects(t *testing.T) {
	builtin := builtinSet(t)
	for _, tc := range []struct {
		name  string
		files map[string][]byte
		file  string
		check Check
	}{
		{
			"detector",
			map[string][]byte{"ACME-001.yaml": custom(t,
				`  subject: { kind: mcp_server }
  where: { path: /name, matches: "^internal-" }`, `  detector: mcp_shadowing`)},
			"ACME-001.yaml", CheckSchema,
		},
		{"SCN id", map[string][]byte{"SCN-999.yaml": custom(t, "ACME-001", "SCN-999")}, "SCN-999.yaml", CheckSchema},
		{"built-in release", map[string][]byte{"ACME-001.yaml": custom(t, "release: custom", "release: scan-0.1")}, "ACME-001.yaml", CheckSchema},
		{
			"duplicate id",
			map[string][]byte{"a.yaml": custom(t), "b.yaml": custom(t)},
			"b.yaml", CheckUniqueID,
		},
		{
			"unknown list",
			map[string][]byte{"ACME-001.yaml": custom(t, `matches: "^internal-"`, `in_list: no_such_list`)},
			"ACME-001.yaml", CheckInList,
		},
		{
			"too large",
			map[string][]byte{"ACME-001.yaml": append(custom(t), []byte("# "+strings.Repeat("x", MaxCustomFileSize))...)},
			"ACME-001.yaml", CheckCustomLimit,
		},
		{"yml", map[string][]byte{"ACME-001.yml": custom(t)}, "ACME-001.yml", CheckCustomLimit},
		{"not YAML", map[string][]byte{"ACME-001.yaml": []byte("[")}, "ACME-001.yaml", CheckSchema},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := LoadCustom(mapFS(tc.files), ".", builtin, BuiltinRegistry())
			if got != nil || err == nil {
				t.Fatalf("LoadCustom = %v, %v; want no rule and an error", got, err)
			}
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("error %v is not a *ValidationError", err)
			}
			if ve.File != tc.file || ve.Check != tc.check {
				t.Errorf("fault = %s %s, want %s %s (%v)", ve.File, ve.Check, tc.file, tc.check, err)
			}
			if !strings.Contains(err.Error(), tc.file) {
				t.Errorf("message %q does not name the file %s", err, tc.file)
			}
		})
	}
}

// TestLoadCustomDuplicatesBuiltin: a custom id equal to a built-in id is
// refused. The schema already refuses an SCN- id for a custom rule, so the
// built-in set here holds a rule with a custom-looking id.
func TestLoadCustomDuplicatesBuiltin(t *testing.T) {
	builtin := []*Rule{{ID: "ACME-001", Release: "scan-0.1"}}
	_, err := LoadCustom(mapFS(map[string][]byte{"x.yaml": custom(t)}), ".", builtin, BuiltinRegistry())
	var ve *ValidationError
	if !errors.As(err, &ve) || ve.Check != CheckUniqueID || ve.File != "x.yaml" {
		t.Fatalf("error = %v, want unique_id of x.yaml", err)
	}
}

// TestLoadCustomFileLimit: 200 rule files are not refused for their number;
// a 201st is refused and named before any file is read. The 200 files are
// not YAML, so that each fails fast at parse instead of compiling a rule.
func TestLoadCustomFileLimit(t *testing.T) {
	files := map[string][]byte{}
	for i := range MaxCustomFiles {
		files[fmt.Sprintf("ACME-%03d.yaml", i)] = []byte("[")
	}
	_, err := LoadCustom(mapFS(files), ".", nil, BuiltinRegistry())
	var joined interface{ Unwrap() []error }
	if !errors.As(err, &joined) || len(joined.Unwrap()) != MaxCustomFiles {
		t.Fatalf("200 files: %v; want one schema fault per file", err)
	}
	for _, e := range joined.Unwrap() {
		var ve *ValidationError
		if !errors.As(e, &ve) || ve.Check == CheckCustomLimit {
			t.Fatalf("200 files: fault %v; want a schema fault, not custom_limit", e)
		}
	}
	files["ACME-999.yaml"] = custom(t, "ACME-001", "ACME-999")
	got, err := LoadCustom(mapFS(files), ".", nil, BuiltinRegistry())
	var ve *ValidationError
	if got != nil || !errors.As(err, &ve) || ve.Check != CheckCustomLimit || ve.File != "ACME-999.yaml" {
		t.Fatalf("201 files: %d rules, %v; want custom_limit naming ACME-999.yaml", len(got), err)
	}
}

// TestLoadCustomCopies: copies read earlier load like the files of a
// directory: only *.yaml directly in dir, each fault names its file, and the
// file number and size limits hold.
func TestLoadCustomCopies(t *testing.T) {
	const dir = ".secruna/rules"
	builtin := builtinSet(t)
	got, err := LoadCustomCopies(map[string][]byte{
		dir + "/b.yaml":                       custom(t, "ACME-001", "ACME-002"),
		dir + "/a.yaml":                       custom(t),
		dir + "/README.md":                    []byte("text"),
		dir + "/ACME-001.tests/tp/case.yaml":  []byte("scope: repo\n"),
		".secruna/scan.yaml":                  []byte("schema: secruna.scan-config/v1\n"),
		dir + "/ACME-001.tests/tp/other.yaml": []byte("["),
	}, dir, builtin, BuiltinRegistry())
	if err != nil {
		t.Fatalf("LoadCustomCopies: %v", err)
	}
	var ids []string
	for _, r := range got {
		ids = append(ids, r.ID)
	}
	if diff := cmp.Diff([]string{"ACME-001", "ACME-002"}, ids); diff != "" {
		t.Errorf("rule ids (-want +got):\n%s", diff)
	}

	tooMany := map[string][]byte{}
	for i := range MaxCustomFiles + 1 {
		tooMany[fmt.Sprintf("%s/r%03d.yaml", dir, i)] = []byte("[")
	}
	for name, tc := range map[string]struct {
		files map[string][]byte
		check Check
		file  string
	}{
		"empty file":     {map[string][]byte{dir + "/a.yaml": {}}, "", dir + "/a.yaml"},
		"yml":            {map[string][]byte{dir + "/a.yml": custom(t)}, CheckCustomLimit, dir + "/a.yml"},
		"SCN id":         {map[string][]byte{dir + "/a.yaml": custom(t, "ACME-001", "SCN-999")}, CheckSchema, dir + "/a.yaml"},
		"duplicate":      {map[string][]byte{dir + "/a.yaml": custom(t), dir + "/b.yaml": custom(t)}, CheckUniqueID, dir + "/b.yaml"},
		"oversized":      {map[string][]byte{dir + "/a.yaml": make([]byte, MaxCustomFileSize+1)}, CheckCustomLimit, dir + "/a.yaml"},
		"too many files": {tooMany, CheckCustomLimit, dir + "/r200.yaml"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := LoadCustomCopies(tc.files, dir, builtin, BuiltinRegistry())
			var v *ValidationError
			if got != nil || !errors.As(err, &v) {
				t.Fatalf("LoadCustomCopies = %v, %v; want no rule and a *ValidationError", got, err)
			}
			if v.File != tc.file || tc.check != "" && v.Check != tc.check {
				t.Errorf("fault %s in %s, want %s in %s", v.Check, v.File, tc.check, tc.file)
			}
		})
	}
}

// TestLoadCustomNamesEscaped: a file name with control characters is
// written escaped in the error, never raw.
func TestLoadCustomNamesEscaped(t *testing.T) {
	_, err := LoadCustom(mapFS(map[string][]byte{"a\x1b[31m.yaml": []byte("[")}), ".", nil, BuiltinRegistry())
	if err == nil || strings.Contains(err.Error(), "\x1b") {
		t.Fatalf("error %q, want an error without a raw control character", err)
	}
}

// TestScopeCustom: findings and not_assessed records of a custom rule are
// kept only in the unit that holds the rule, and its findings carry
// custom: true; built-in records are left as they are.
func TestScopeCustom(t *testing.T) {
	set := []*Rule{{ID: "ACME-001", Release: CustomRelease}}
	findings := []schema.Finding{
		{RuleID: "ACME-001", Unit: "repo-a"},
		{RuleID: "ACME-001", Unit: "user"},
		{RuleID: "SCN-501", Unit: "repo-a"},
		{RuleID: "SCN-501", Unit: "user"},
	}
	na := []schema.NotAssessed{
		{RuleID: "ACME-001", Unit: "repo-a", Reason: "input_unparsed"},
		{RuleID: "ACME-001", Unit: "user", Reason: "scope_not_scanned"},
		{RuleID: "SCN-501", Unit: "user", Reason: "input_unparsed"},
	}
	gotF, gotNA := ScopeCustom("repo-a", set, findings, na)
	wantF := []schema.Finding{
		{RuleID: "ACME-001", Unit: "repo-a", Custom: true},
		{RuleID: "SCN-501", Unit: "repo-a"},
		{RuleID: "SCN-501", Unit: "user"},
	}
	wantNA := []schema.NotAssessed{
		{RuleID: "ACME-001", Unit: "repo-a", Reason: "input_unparsed"},
		{RuleID: "SCN-501", Unit: "user", Reason: "input_unparsed"},
	}
	if diff := cmp.Diff(wantF, gotF); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(wantNA, gotNA); diff != "" {
		t.Errorf("not assessed (-want +got):\n%s", diff)
	}
}

// FuzzCustomRule: the custom-rule loader, whose files come from the scanned
// repository, never panics; it returns rules or an error, never both and
// never neither for a set with a rule file, and every rule it returns is a
// declarative custom rule. Like FuzzRuleFile it returns within one second
// per input, with the heap below maxHeap after it. A short run spends its
// time minimising new inputs, which are not counted as executions (it
// reports 0/sec); -fuzzminimizetime=200x, as in CI, shows the throughput.
func FuzzCustomRule(f *testing.F) {
	f.Add([]byte(customRule), []byte("schema: secruna.rule/v1\n"))
	f.Add(custom(f, "ACME-001", "SCN-999"), []byte(customRule))
	f.Add(custom(f, "release: custom", "release: scan-0.1"), []byte("["))
	f.Add([]byte("a: &a [*a, *a]\n"), []byte("{}"))
	set := builtinSet(f)
	reg := BuiltinRegistry()
	f.Fuzz(func(t *testing.T, a, b []byte) {
		var (
			got []*Rule
			err error
		)
		done := make(chan struct{})
		go func() {
			defer close(done)
			got, err = LoadCustom(mapFS(map[string][]byte{"a.yaml": a, "b.yaml": b}), ".", set, reg)
		}()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("LoadCustom did not return within one second")
		}
		if heap := heapBytes(); heap > maxHeap {
			t.Fatalf("heap is %d bytes after LoadCustom, above %d", heap, maxHeap)
		}
		if (err == nil) == (got == nil) {
			t.Fatalf("LoadCustom = %d rules, %v; want exactly one of rules and error", len(got), err)
		}
		for _, r := range got {
			if r.Release != CustomRelease || r.Match.Detector != "" || strings.HasPrefix(r.ID, "SCN-") {
				t.Fatalf("loaded rule %s release %s detector %q is not a declarative custom rule", r.ID, r.Release, r.Match.Detector)
			}
		}
	})
}
