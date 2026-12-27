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
	"regexp"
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
	actions   = "testdata/conformance/policy-examples.jsonl"
	further   = "testdata/conformance/policy-v1/actions.jsonl"
	digests   = "testdata/conformance/policy-v1/frozen.json"
)

// tree copies the files that the check reads into memory, so that a test can change them.
func tree(t *testing.T) fstest.MapFS {
	t.Helper()

	root, out := os.DirFS(repoRoot), fstest.MapFS{}

	for _, pattern := range []string{
		schema, embedded, frozen, "policies/*.yaml", "docs/examples/policy/*.yaml", "docs/examples/policy/rejected/*.yaml",
		"testdata/conformance/policy-example*", "testdata/conformance/policy-v1/*.json*", "testdata/conformance/policy-v1/*/*",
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
// two examples, for the tests that run the check many times. The check has no finding on it
// (TestSmallTreeIsClean), so that a finding comes from the change of the test.
func smallTree(t *testing.T) fstest.MapFS {
	t.Helper()

	out := tree(t)
	for name := range out {
		keep := !strings.HasSuffix(name, ".yaml") && !strings.HasPrefix(name, cases) || strings.Contains(name, "/base/")
		for _, stem := range []string{"01-baseline", "02-org-approvers", "08c-team-docs-rejected", "r1-unknown-top-level-key", "/baseline", "/strict", "template-baseline", "template-baseline-2", "template-baseline-3", "template-strict"} {
			keep = keep || strings.Contains(name, stem+".")
		}

		if !keep {
			delete(out, name)
		}
	}

	cut := func(name, from string) {
		head, _, found := strings.Cut(string(out[name].Data), from)
		if !found {
			t.Fatalf("%s does not contain %q", name, from)
		}

		out[name] = &fstest.MapFile{Data: []byte(head)}
	}
	cut(actions, `{"id": "E03-R01"`)
	cut("testdata/conformance/policy-example-rows.md", "### Example 3 ")

	// The records keep the lines of what is left: the files, and the actions of the examples 1, 2
	// and 11.
	member := regexp.MustCompile(`(?m)^ +"([^"]+)": ".*\n`)
	dropped := regexp.MustCompile(`^E(0[3-9]|10)-`)
	lastComma := regexp.MustCompile(`,(\n *})`)

	for name, f := range out {
		if name != digests && (!strings.HasPrefix(name, cases) || !strings.HasSuffix(name, ".json")) {
			continue
		}

		data := member.ReplaceAllFunc(f.Data, func(line []byte) []byte {
			key := string(member.FindSubmatch(line)[1])
			if dropped.MatchString(key) || strings.HasSuffix(key, ".yaml") && out["testdata/conformance/policy-v1/"+key] == nil {
				return nil
			}

			return line
		})
		out[name] = &fstest.MapFile{Data: lastComma.ReplaceAll(data, []byte("$1"))}
	}

	return out
}

// TestSmallTreeIsClean: the negative controls start from a tree without a finding.
func TestSmallTreeIsClean(t *testing.T) {
	t.Parallel()

	report, err := langfreeze.Check(smallTree(t))
	if err != nil {
		t.Fatal(err)
	}

	if len(report.Findings) != 0 || report.Cases != 8 {
		t.Errorf("%d cases, findings:\n%s", report.Cases, strings.Join(report.Findings, "\n"))
	}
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
// not valid, and every other case has decisions. Where a conformance vector evaluates its first
// action with the documents of a case, the corpus records the decision, the exception, the second
// approver and the enforcement that the vector expects. Not compared are the further actions of a
// vector, and a vector that needs unreachable approvers, an untrusted repository document or a
// document that no case holds.
func TestCorpusRecordsTheIntendedResults(t *testing.T) {
	t.Parallel()

	type golden struct {
		Source              string
		Valid               bool
		Codes               []string
		Decisions, Enforced map[string]string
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

		if g.Enforced == nil { // the document enforces already
			g.Enforced = g.Decisions
		}

		bySource[g.Source] = g
	}

	compared := map[string]int{}

	for _, line := range strings.Split(strings.TrimSpace(string(files[actions].Data)), "\n")[1:] {
		var v struct {
			ID, Check, Decision, Route, Rule, Record, Exception string

			Enforced, Untrusted bool
			Unreachable         bool `json:"control_unreachable"`
			TwoPerson           bool `json:"two_person"`
			Layers              []struct {
				File    string
				Replace [][2]string
			}
		}
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatal(err)
		}

		// base/org.yaml already has the wider relaxable_by, and every case has its decisions in
		// enforce mode; any other replacement makes a document that no case holds.
		held, switched := true, false

		for _, l := range v.Layers {
			for _, edit := range l.Replace {
				switch edit {
				case [2]string{"mode: observe", "mode: enforce"}:
					switched = true
				case [2]string{"relaxable_by: [team]", "relaxable_by: [team, repo]"}:
				default:
					held = false
				}
			}
		}

		if v.Check != "decide" || v.Unreachable || v.Untrusted || !held || len(v.Layers) == 0 {
			continue
		}

		source := v.Layers[len(v.Layers)-1].File
		compared[source]++

		// A vector states the decision with every rule enforced, unless it asks for the actual
		// record; enforced is always that of the actual record.
		g := bySource["docs/examples/policy/"+source]

		actual, got := g.Decisions[v.ID], g.Enforced[v.ID]
		if switched {
			actual = got
		}

		if v.Record == "actual" {
			got = actual
		}

		want := strings.TrimSpace(v.Decision+" "+v.Route) + " by " + v.Rule
		if got != want && !strings.HasPrefix(got, want+",") {
			t.Errorf("%s: the corpus records %q, the vector expects %q", v.ID, got, want)
		}

		if _, after, _ := strings.Cut(got, ", exception "); after != v.Exception {
			t.Errorf("%s: the corpus records %q, the vector expects the exception %q", v.ID, got, v.Exception)
		}

		if strings.Contains(got, `"two_person":true`) != v.TwoPerson {
			t.Errorf("%s: the corpus records %q, the vector expects two_person %t", v.ID, got, v.TwoPerson)
		}

		if actual == "" || strings.Contains(actual, ", observed") == v.Enforced {
			t.Errorf("%s: the corpus records %q, the vector expects enforced %t", v.ID, actual, v.Enforced)
		}
	}

	for _, source := range []string{"01-baseline", "02-org-approvers", "08a-team-payments", "08b-team-docs", "09-repo-exception", "10-observe-rollout"} {
		if compared[source+".yaml"] < 3 {
			t.Errorf("compared %d vectors of %s only", compared[source+".yaml"], source)
		}
	}
}

// TestCorpusReachesTheOverlays: the relaxation and the second approver of a team rule and the
// exception of a user document each decide a recorded action, so that a regression in one of
// them changes a recorded result.
func TestCorpusReachesTheOverlays(t *testing.T) {
	t.Parallel()

	files := tree(t)

	for _, tc := range []struct{ name, id, want string }{
		{"example-08a-team-payments", "E08-R01", "ask approvers:payments-leads by team:payments/pay-prod-two-person, "},
		{"example-08b-team-docs", "E08-R04", "auto by team:docs/docs-push-feature-auto"},
		{"example-08b-team-docs", "E08-R08", "ask self by org/publish-default"},
		{"example-11-user-exceptions", "E11-R01", "auto by user/exc-8c41f2b3, exception exc-8c41f2b3"},
		{"example-11-user-exceptions", "E11-R02", "ask self by org/publish-default"},
		{"example-11-user-exceptions", "E11-R03", "ask self by org/publish-default"},
	} {
		var g struct{ Enforced map[string]string }
		if err := json.Unmarshal(files[cases+tc.name+".json"].Data, &g); err != nil {
			t.Fatal(err)
		}

		if got := g.Enforced[tc.id]; !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: %s in enforce mode is %q, want %q", tc.name, tc.id, got, tc.want)
		}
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
			replace(t, f, actions, `"id": "E02-R04"`, `"id": "E02-R94"`)
		}, []string{approvers, "E02-R04", "no recorded action"}},
		"enforced decision": {func(t *testing.T, f fstest.MapFS) {
			replace(t, f, cases+"example-01-baseline.json", `"E01-R03": "ask self by default/shell.publish"`, `"E01-R03": "auto by default/shell.publish"`)
		}, []string{cases + "example-01-baseline.json", "with mode enforce", "E01-R03", `"auto by`, `"ask self by`}},
		"changed action": {func(t *testing.T, f fstest.MapFS) {
			replace(t, f, actions, `{"shell": "git status"}`, `{"shell": "git log"}`)
		}, []string{digests, "E01-R01", "changed"}},
		"changed further action": {func(t *testing.T, f fstest.MapFS) {
			replace(t, f, further, `2026-11-30T10:00`, `2026-11-30T11:00`)
		}, []string{digests, "E11-R03", "changed"}},
		"new action": {func(t *testing.T, f fstest.MapFS) {
			replace(t, f, digests, `"E02-R04": `, `"E99-R04": `)
		}, []string{digests, "E02-R04", "no recorded digest"}},
		"built-in layer": {func(t *testing.T, f fstest.MapFS) {
			replace(t, f, "testdata/conformance/policy-v1/base/builtin.yaml", `reason: "Credential`, `reason: "The credential`)
		}, []string{digests, "base/builtin.yaml", "changed"}},
		"organisation layer": {func(t *testing.T, f fstest.MapFS) {
			replace(t, f, "testdata/conformance/policy-v1/base/org.yaml", `reason: "Infrastructure`, `reason: "An infrastructure`)
		}, []string{digests, "base/org.yaml", "changed"}},
		"case and source document": {func(t *testing.T, f fstest.MapFS) {
			for _, name := range []string{"policies/strict.yaml", cases + "template-strict.yaml"} {
				replace(t, f, name, `version: 1`, `version: 1 # one`)
			}
		}, []string{digests, "cases/template-strict.yaml", "changed"}},
		"removed case and source": {func(_ *testing.T, f fstest.MapFS) {
			for _, name := range []string{"policies/strict.yaml", cases + "template-strict.yaml", cases + "template-strict.json"} {
				delete(f, name)
			}
		}, []string{digests, "cases/template-strict.yaml", "missing"}},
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
		}, []string{approvers, "no readable recorded result"}},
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
		schema, embedded, frozen, "policies/", "docs/examples/policy/", "docs/examples/policy/rejected/", actions, further, digests,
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
// document a second case beside the first, and leaves a recorded decision and a recorded digest
// that differ.
func TestRecordAddsAndNeverChanges(t *testing.T) {
	t.Parallel()

	files := smallTree(t)
	strict := files[cases+"template-strict.json"].Data
	delete(files, cases+"template-strict.yaml")
	delete(files, cases+"template-strict.json")
	replace(t, files, approvers, `"E02-R04": "auto `, `"E02-R04": "blocked `)
	replace(t, files, "docs/examples/policy/01-baseline.yaml", `mode: observe`, `mode: enforce`)
	replace(t, files, actions, `"at": "2026-11-24T10:00"`, `"at": "2026-11-24T11:00"`) // E01-R01
	dir := writeTree(t, files)

	added, err := langfreeze.Record(dir)
	if err != nil {
		t.Fatal(err)
	}

	if want := cases + "example-01-baseline-2.json " + cases + "template-strict.json " + digests; strings.Join(added, " ") != want {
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

	if len(report.Findings) != 2 || !strings.Contains(report.Findings[0], "E01-R01") || !strings.Contains(report.Findings[1], "E02-R04") {
		t.Errorf("findings after -record: %q, want the changed action and the changed decision only", report.Findings)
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
		"violation": {[]string{"-root", violation}, kit.ExitViolation, "(example 02-org-approvers): the decision for E02-R04 was "},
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
