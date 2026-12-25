// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package langfreeze_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/langfreeze"
)

const (
	repoRoot  = "../../.."
	schema    = "schemas/policy-v1.schema.json"
	embedded  = "pkg/schema/schemas/policy-v1.schema.json"
	frozen    = "schemas/frozen/policy-v1.schema.json"
	cases     = "testdata/conformance/policy-v1/cases/"
	approvers = cases + "example-02-org-approvers.json"
)

// tree copies the files that the check reads into memory, so that a test can change them.
func tree(t *testing.T) fstest.MapFS {
	t.Helper()

	root, out := os.DirFS(repoRoot), fstest.MapFS{}

	for _, pattern := range []string{
		schema, embedded, frozen, "policies/*.yaml", "docs/examples/policy/*.yaml", "docs/examples/policy/rejected/*.yaml",
		"testdata/conformance/policy-example*", "testdata/conformance/policy-v1/*/*",
	} {
		names, err := fs.Glob(root, pattern)
		if err != nil || len(names) == 0 {
			t.Fatalf("%s: %d files, %v", pattern, len(names), err)
		}

		for _, name := range names {
			data, err := fs.ReadFile(root, name)
			if err != nil {
				t.Fatal(err)
			}

			out[name] = &fstest.MapFile{Data: data}
		}
	}

	return out
}

// smallTree is the tree with a few documents and their cases and with the actions of the first
// two examples, for the tests that run the check many times.
func smallTree(t *testing.T) fstest.MapFS {
	t.Helper()

	out := tree(t)
	for name := range out {
		keep := !strings.HasSuffix(name, ".yaml") && !strings.HasPrefix(name, cases) || strings.Contains(name, "/base/")
		for _, stem := range []string{"01-baseline", "02-org-approvers", "08c-team-docs-rejected", "r1-unknown-top-level-key", "/baseline", "/strict", "template-baseline", "template-strict"} {
			keep = keep || strings.Contains(name, stem+".")
		}

		if !keep {
			delete(out, name)
		}
	}

	const actions = "testdata/conformance/policy-examples.jsonl"

	head, _, found := strings.Cut(string(out[actions].Data), `{"id": "E03-R01"`)
	if !found {
		t.Fatal("no vector E03-R01")
	}

	out[actions] = &fstest.MapFile{Data: []byte(head)}

	return out
}

// replace changes the first occurrence of old in one file of the tree.
func replace(t *testing.T, files fstest.MapFS, name, old, text string) {
	t.Helper()

	f, ok := files[name]
	if !ok || !bytes.Contains(f.Data, []byte(old)) {
		t.Fatalf("%s does not contain %q", name, old)
	}

	files[name] = &fstest.MapFile{Data: bytes.Replace(f.Data, []byte(old), []byte(text), 1)}
}

// TestPolicyLanguageIsFrozen: both schema copies are compatible with the frozen copy, and every
// case of the corpus still has its recorded result.
func TestPolicyLanguageIsFrozen(t *testing.T) {
	t.Parallel()

	report, err := langfreeze.Check(os.DirFS(repoRoot))
	if err != nil {
		t.Fatal(err)
	}

	for _, finding := range report.Findings {
		t.Error(finding)
	}

	// Thirteen example documents, six rejected ones and the templates.
	if report.Schemas != 2 || report.Cases < 23 || report.Decisions < 1000 {
		t.Errorf("the check looked at %d schemas, %d cases and %d decisions", report.Schemas, report.Cases, report.Decisions)
	}
}

// TestCorpusRecordsTheIntendedResults: only the malformed examples and the rejected overlay are
// not valid, every other case has decisions, and a decision of the corpus is the one that the
// conformance vector of the same action expects of the same document.
func TestCorpusRecordsTheIntendedResults(t *testing.T) {
	t.Parallel()

	type golden struct {
		Source    string
		Valid     bool
		Codes     []string
		Decisions map[string]string
	}

	files, bySource := tree(t), map[string]golden{}

	for name, f := range files {
		if !strings.HasPrefix(name, cases) || !strings.HasSuffix(name, ".json") {
			continue
		}

		var g golden
		if err := json.Unmarshal(f.Data, &g); err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		rejected := strings.Contains(g.Source, "rejected")
		if g.Valid == rejected || (len(g.Decisions) == 0) != rejected || rejected && !strings.HasPrefix(strings.Join(g.Codes, " "), "POL-E") {
			t.Errorf("%s: valid %t, %d decisions, codes %v", name, g.Valid, len(g.Decisions), g.Codes)
		}

		bySource[g.Source] = g
	}

	compared := 0

	for _, line := range strings.Split(strings.TrimSpace(string(files["testdata/conformance/policy-examples.jsonl"].Data)), "\n")[1:] {
		var v struct {
			ID, Check, Decision, Route, Rule string
			Unreachable                      bool `json:"control_unreachable"`
			Layers                           []struct {
				File    string
				Replace [][2]string
			}
		}
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatal(err)
		}

		if v.Check != "decide" || v.Unreachable || len(v.Layers) != 1 || len(v.Layers[0].Replace) != 0 {
			continue // evaluated with another policy than the document of the case
		}

		compared++

		want := strings.TrimSpace(v.Decision+" "+v.Route) + " by " + v.Rule
		if got := bySource["docs/examples/policy/"+v.Layers[0].File].Decisions[v.ID]; got != want && !strings.HasPrefix(got, want+",") {
			t.Errorf("%s: the corpus records %q, the vector expects %q", v.ID, got, want)
		}
	}

	if compared < 40 {
		t.Errorf("compared %d vectors only", compared)
	}
}

// small is a schema with one of each construct that the policy schema uses.
const small = `{
  "type": "object", "description": "A document.", "required": ["version"], "additionalProperties": false,
  "properties": {
    "version": {"const": 1},
    "mode": {"type": "string", "enum": ["observe", "enforce"], "default": "observe"},
    "name": {"type": "string", "pattern": "^[a-z]+$", "maxLength": 80},
    "scopes": {"type": "object", "propertyNames": {"not": {"enum": ["guard"]}}, "additionalProperties": {"type": "string"}},
    "open": {"type": "object", "properties": {"a": {"type": "string"}}},
    "rules": {"type": "array", "items": {"$ref": "#/$defs/rule"}}
  },
  "$defs": {
    "rule": {
      "type": "object", "required": ["id"], "additionalProperties": false,
      "properties": {"id": {"type": "string"}, "then": {"oneOf": [{"type": "string"}, {"type": "object"}]}}
    }
  }
}`

// TestSchemaNegativeControls: every change that version 1 forbids fails with the JSON pointer of
// the change, and the additions that an older binary rejects pass.
func TestSchemaNegativeControls(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		old, text string
		want      string // the start of the only finding; empty when the change is allowed
	}{
		"no change":                {`"observe"`, `"observe"`, ""},
		"removed key":              {`"open": {"type": "object", "properties": {"a": {"type": "string"}}},`, ``, "/properties/open: "},
		"renamed key":              {`"then": {"oneOf"`, `"do": {"oneOf"`, "/$defs/rule/properties/then: "},
		"changed type":             {`"name": {"type": "string"`, `"name": {"type": "integer"`, "/properties/name/type: "},
		"removed enum value":       {`["observe", "enforce"]`, `["observe"]`, `/properties/mode/enum: "enforce" was removed`},
		"added enum value":         {`["observe", "enforce"]`, `["observe", "enforce", "off"]`, `/properties/mode/enum: "off" was added`},
		"changed default":          {`"default": "observe"`, `"default": "enforce"`, "/properties/mode/default: "},
		"removed default":          {`, "default": "observe"`, ``, "/properties/mode/default: "},
		"key made required":        {`"required": ["id"]`, `"required": ["id", "then"]`, `/$defs/rule/required: "then" became required`},
		"key made optional":        {`"required": ["id"]`, `"required": []`, `/$defs/rule/required: "id" `},
		"changed pattern":          {`^[a-z]+$`, `^[a-z0-9]+$`, "/properties/name/pattern: "},
		"changed bound":            {`"maxLength": 80`, `"maxLength": 40`, "/properties/name/maxLength: "},
		"new constraint":           {`"maxLength": 80`, `"maxLength": 80, "minLength": 2`, "/properties/name/minLength: "},
		"changed const":            {`"const": 1`, `"const": 2`, "/properties/version/const: "},
		"unknown keys accepted":    {`"required": ["id"], "additionalProperties": false`, `"required": ["id"], "additionalProperties": true`, "/$defs/rule/additionalProperties: "},
		"unknown keys not refused": {`"required": ["id"], "additionalProperties": false,`, `"required": ["id"],`, "/$defs/rule/additionalProperties: "},
		"changed reference":        {`"$ref": "#/$defs/rule"`, `"$ref": "#/$defs/other"`, "/properties/rules/items/$ref: "},
		"new alternative":          {`{"type": "object"}]`, `{"type": "object"}, {"type": "null"}]`, "/$defs/rule/properties/then/oneOf: "},
		"changed alternative":      {`[{"type": "string"}, `, `[{"type": "null"}, `, "/$defs/rule/properties/then/oneOf/0/type: "},
		"removed definition":       {`"rule": {`, `"rules": {`, "/$defs/rule: "},
		"changed reserved name":    {`["guard"]`, `["guard", "infra"]`, `/properties/scopes/propertyNames/not/enum: "infra" was added`},
		"new key in open object":   {`{"a": {"type": "string"}}`, `{"a": {"type": "string"}, "b": {"type": "string"}}`, "/properties/open/properties/b: "},

		"new optional key":        {`"version": {"const": 1},`, `"version": {"const": 1}, "owner": {"type": "string", "default": "x"},`, ""},
		"new optional nested key": {`{"id": {"type": "string"},`, `{"id": {"type": "string"}, "title": {"$ref": "#/$defs/title"},`, ""},
		"new definition":          {`"rule": {`, `"title": {"type": "string"}, "rule": {`, ""},
		"changed description":     {`A document.`, `One document.`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if !strings.Contains(small, tc.old) {
				t.Fatalf("the schema does not contain %q", tc.old)
			}

			got, err := langfreeze.CompareSchema([]byte(small), []byte(strings.Replace(small, tc.old, tc.text, 1)))
			if err != nil {
				t.Fatal(err)
			}

			switch {
			case tc.want == "" && len(got) != 0:
				t.Errorf("findings %q, want none", got)
			case tc.want != "" && (len(got) != 1 || !strings.HasPrefix(got[0], tc.want)):
				t.Errorf("findings %q, want one that starts with %q", got, tc.want)
			}
		})
	}
}

// TestNewRequiredKeyFails: a new key is an addition only while it is optional.
func TestNewRequiredKeyFails(t *testing.T) {
	t.Parallel()

	changed := strings.Replace(small, `"required": ["version"]`, `"required": ["version", "owner"]`, 1)
	changed = strings.Replace(changed, `"version": {`, `"owner": {"type": "string"}, "version": {`, 1)

	got, err := langfreeze.CompareSchema([]byte(small), []byte(changed))
	if err != nil || len(got) != 1 || !strings.HasPrefix(got[0], `/required: "owner" became required`) {
		t.Errorf("findings %q, %v", got, err)
	}
}

// TestUnparsableSchemaIsNoPass: a schema that is not one JSON object is an error, never "no finding".
func TestUnparsableSchemaIsNoPass(t *testing.T) {
	t.Parallel()

	for _, text := range []string{``, `null`, `[]`, `{`, `{} {}`, `{"type": "object", "type": "string"}`} {
		if got, err := langfreeze.CompareSchema([]byte(small), []byte(text)); err == nil {
			t.Errorf("current %q: findings %q and no error", text, got)
		}

		if got, err := langfreeze.CompareSchema([]byte(text), []byte(small)); err == nil {
			t.Errorf("frozen %q: findings %q and no error", text, got)
		}
	}
}

// TestCheckNegativeControls changes one file of the real tree at a time.
func TestCheckNegativeControls(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		change func(*testing.T, fstest.MapFS)
		want   []string // the parts of one finding
	}{
		"published schema": {func(t *testing.T, f fstest.MapFS) {
			replace(t, f, schema, `"default": "observe"`, `"default": "enforce"`)
		}, []string{schema + "#/properties/mode/default: "}},
		"embedded schema": {func(t *testing.T, f fstest.MapFS) {
			replace(t, f, embedded, `"default": "observe"`, `"default": "enforce"`)
		}, []string{embedded + "#/properties/mode/default: "}},
		"frozen schema": {func(t *testing.T, f fstest.MapFS) {
			for _, name := range []string{schema, embedded, frozen} {
				replace(t, f, name, `"default": "observe"`, `"default": "enforce"`)
			}
		}, []string{frozen + ": "}},
		"recorded decision": {func(t *testing.T, f fstest.MapFS) {
			replace(t, f, approvers, `"E02-R04": "auto `, `"E02-R04": "blocked `)
		}, []string{approvers, "example 02-org-approvers", "E02-R04", `"blocked `, `"auto `}},
		"removed decision": {func(t *testing.T, f fstest.MapFS) {
			replace(t, f, approvers, `"E02-R04": `, `"E99-R04": `)
		}, []string{approvers, "E02-R04", "no recorded decision"}},
		"removed action": {func(t *testing.T, f fstest.MapFS) {
			replace(t, f, "testdata/conformance/policy-examples.jsonl", `"id": "E02-R04"`, `"id": "E02-R94"`)
		}, []string{approvers, "E02-R04", "no recorded action"}},
		"recorded codes": {func(t *testing.T, f fstest.MapFS) {
			replace(t, f, cases+"example-08c-team-docs-rejected.json", `POL-E031`, `POL-E030`)
		}, []string{"example-08c-team-docs-rejected.json", "POL-E030", "POL-E031"}},
		"recorded validity": {func(t *testing.T, f fstest.MapFS) {
			replace(t, f, cases+"example-08c-team-docs-rejected.json", `"valid": false`, `"valid": true`)
		}, []string{"example-08c-team-docs-rejected.json", "valid"}},
		"case document": {func(t *testing.T, f fstest.MapFS) {
			replace(t, f, cases+"template-baseline.yaml", `outbound: blocked, unknown`, `outbound: auto, unknown`)
		}, []string{cases + "template-baseline.json", "E01-R04"}},
		"missing case": {func(_ *testing.T, f fstest.MapFS) {
			delete(f, cases+"template-strict.yaml")
			delete(f, cases+"template-strict.json")
		}, []string{"policies/strict.yaml", "no case"}},
		"missing document": {func(_ *testing.T, f fstest.MapFS) {
			delete(f, cases+"template-strict.yaml")
		}, []string{cases + "template-strict.yaml"}},
		"missing result": {func(_ *testing.T, f fstest.MapFS) {
			delete(f, cases+"template-strict.json")
		}, []string{cases + "template-strict.json"}},
		"unreadable result": {func(_ *testing.T, f fstest.MapFS) {
			f[approvers] = &fstest.MapFile{Data: []byte(`{}`)}
		}, []string{approvers}},
		"new template": {func(_ *testing.T, f fstest.MapFS) {
			f["policies/new.yaml"] = &fstest.MapFile{Data: []byte("version: 1\nname: new\n")}
		}, []string{"policies/new.yaml", "no case"}},
		"changed example": {func(t *testing.T, f fstest.MapFS) {
			replace(t, f, "docs/examples/policy/01-baseline.yaml", `mode: observe`, `mode: enforce`)
		}, []string{"docs/examples/policy/01-baseline.yaml", "no case"}},
		"removed example": {func(_ *testing.T, f fstest.MapFS) {
			delete(f, "docs/examples/policy/02-org-approvers.yaml")
		}, []string{"Example 2 has no document"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			files := smallTree(t)
			tc.change(t, files)

			report, err := langfreeze.Check(files)
			if err != nil {
				t.Fatal(err)
			}

			for _, finding := range report.Findings {
				found := true
				for _, part := range tc.want {
					found = found && strings.Contains(finding, part)
				}

				if found {
					return
				}
			}

			t.Errorf("no finding with %q in:\n%s", tc.want, strings.Join(report.Findings, "\n"))
		})
	}
}

// TestCheckCannotRun: without an input the check has not run; it is never "no finding".
func TestCheckCannotRun(t *testing.T) {
	t.Parallel()

	for _, prefix := range []string{
		schema, embedded, frozen, "policies/", "docs/examples/policy/", "docs/examples/policy/rejected/", "testdata/conformance/policy-examples.jsonl",
		"testdata/conformance/policy-example-rows.md", "testdata/conformance/policy-v1/base/", cases,
	} {
		files := smallTree(t)
		for name := range files {
			if strings.HasPrefix(name, prefix) {
				delete(files, name)
			}
		}

		if report, err := langfreeze.Check(files); err == nil {
			t.Errorf("without %s: no error, findings %q", prefix, report.Findings)
		}
	}
}

// writeTree writes the tree to a directory and returns the directory.
func writeTree(t *testing.T, files fstest.MapFS) string {
	t.Helper()

	dir := t.TempDir()
	for name, f := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(path, f.Data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return dir
}

// TestRecordAddsAndNeverChanges: -record restores a missing case byte for byte, gives a changed
// document a second case beside the first, and leaves a recorded decision that differs.
func TestRecordAddsAndNeverChanges(t *testing.T) {
	t.Parallel()

	files := tree(t)
	strict := files[cases+"template-strict.json"].Data
	delete(files, cases+"template-strict.yaml")
	delete(files, cases+"template-strict.json")
	replace(t, files, approvers, `"E02-R04": "auto `, `"E02-R04": "blocked `)
	replace(t, files, "docs/examples/policy/01-baseline.yaml", `mode: observe`, `mode: enforce`)
	dir := writeTree(t, files)

	added, err := langfreeze.Record(dir)
	if err != nil {
		t.Fatal(err)
	}

	if want := cases + "example-01-baseline-2.json " + cases + "template-strict.json"; strings.Join(added, " ") != want {
		t.Errorf("added %q, want %q", added, want)
	}

	after := os.DirFS(dir)

	if got, err := fs.ReadFile(after, cases+"template-strict.json"); err != nil || !bytes.Equal(got, strict) {
		t.Errorf("the restored case differs from the recorded one (%v)", err)
	}

	report, err := langfreeze.Check(after)
	if err != nil {
		t.Fatal(err)
	}

	if len(report.Findings) != 1 || !strings.Contains(report.Findings[0], "E02-R04") {
		t.Errorf("findings after -record: %q, want the changed decision only", report.Findings)
	}
}

// TestMainExitCodes: 0 clean, 1 violation, 2 could not run.
func TestMainExitCodes(t *testing.T) {
	t.Parallel()

	files := smallTree(t)
	replace(t, files, approvers, `"E02-R04": "auto `, `"E02-R04": "blocked `)
	violation := writeTree(t, files)

	for name, tc := range map[string]struct {
		args   []string
		code   int
		output string
	}{
		"clean":     {[]string{"-root", repoRoot}, kit.ExitClean, "langfreeze: ok: 2 schemas, "},
		"violation": {[]string{"-root", violation}, kit.ExitViolation, "example 02-org-approvers"},
		"no tree":   {[]string{"-root", t.TempDir()}, kit.ExitCannotRun, "langfreeze: the check did not run: "},
		"argument":  {[]string{"x"}, kit.ExitCannotRun, "langfreeze: usage: "},
		"flag":      {[]string{"-x"}, kit.ExitCannotRun, "langfreeze: usage: "},
	} {
		var stdout, stderr bytes.Buffer

		code := langfreeze.Main(context.Background(), tc.args, &stdout, &stderr)
		if output := stdout.String() + stderr.String(); code != tc.code || !strings.Contains(output, tc.output) {
			t.Errorf("%s: exit code %d, output %q; want %d and %q", name, code, output, tc.code, tc.output)
		}
	}
}
