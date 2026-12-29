// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
)

const (
	publishedDir = "../../schemas"
	designDir    = "../../docs/schemas"
	examplesDir  = "../../docs/examples/scan"
	metaschema   = "https://json-schema.org/draft/2020-12/schema"
)

func readFile(t *testing.T, path string) []byte {
	t.Helper()

	b, err := os.ReadFile(filepath.FromSlash(path))
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	return b
}

// yamlFile returns the YAML document at path as JSON.
func yamlFile(t *testing.T, path string) []byte {
	t.Helper()

	doc, dup, err := yamlToJSON(readFile(t, path))
	if err != nil || dup != nil {
		t.Fatalf("yamlToJSON(%s) = %v, %v", path, dup, err)
	}

	return doc
}

// scanConfigExample returns docs/examples/scan/scan.yaml as JSON.
func scanConfigExample(t *testing.T) []byte {
	t.Helper()

	return yamlFile(t, examplesDir+"/scan.yaml")
}

// withMember returns doc (a JSON object) with the top-level member key set to value.
func withMember(t *testing.T, doc []byte, key string, value any) []byte {
	t.Helper()

	var obj map[string]json.RawMessage
	if err := json.Unmarshal(doc, &obj); err != nil {
		t.Fatalf("decode: %v", err)
	}

	v, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("encode value: %v", err)
	}

	obj[key] = v

	out, err := json.Marshal(obj)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	return out
}

// TestEverySchemaIsMetaValid meta-validates every file in schemas/ against
// draft 2020-12 and prints one line per schema (acceptance criterion 1).
func TestEverySchemaIsMetaValid(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob(filepath.Join(filepath.FromSlash(publishedDir), "*.schema.json"))
	if err != nil {
		t.Fatal(err)
	}

	slices.Sort(files)

	if len(files) == 0 {
		t.Fatal("schemas/ holds no *.schema.json file")
	}

	meta, err := jsonschema.NewCompiler().Compile(metaschema)
	if err != nil {
		t.Fatalf("compile the draft 2020-12 metaschema: %v", err)
	}

	for _, file := range files {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(readFile(t, file)))
		if err != nil {
			t.Fatalf("%s: not JSON: %v", file, err)
		}

		obj, ok := doc.(map[string]any)
		if !ok || obj["$schema"] != metaschema {
			t.Errorf("%s: $schema is not %s", file, metaschema)
		}

		if err := meta.Validate(doc); err != nil {
			t.Errorf("%s: not valid against draft 2020-12: %v", file, err)

			continue
		}

		t.Logf("meta-valid (draft 2020-12): %s", filepath.Base(file))
	}
}

// TestEmbeddedSchemasAreThePublishedCopies checks that the embedded schemas,
// schemas/ and the design copies under docs/schemas/ hold the
// same bytes, and that every file of schemas/ is embedded under its name.
func TestEmbeddedSchemasAreThePublishedCopies(t *testing.T) {
	t.Parallel()

	want := []string{
		ActionV1, "applied-v1", "audit-export-v1", "audit-v1", BaselineV1, "bundle-v1", ClassifyTableV1, "compile-report-v1", DecisionV1, EventV1, "evidence-manifest-v1", FeedV1, "framework-v1", GuardStatusV1, KeysetV1, "licence-v1", LockV1, "managed-config-v1", "membership-v1", PolicyV1, PRBaseV1, RuleV1, ScanConfigV1, ScanV1, "siem-event-v1", TrustV1,
	}
	if got := Names(); !slices.Equal(got, want) {
		t.Fatalf("Names() = %q, want %q", got, want)
	}

	files, err := filepath.Glob(filepath.Join(filepath.FromSlash(publishedDir), "*.schema.json"))
	if err != nil {
		t.Fatal(err)
	}

	var published []string
	for _, f := range files {
		published = append(published, strings.TrimSuffix(filepath.Base(f), ".schema.json"))
	}

	slices.Sort(published)

	if !slices.Equal(published, want) {
		t.Fatalf("schemas/ holds %q, want %q", published, want)
	}

	for _, name := range want {
		embedded, ok := Source(name)
		if !ok {
			t.Fatalf("Source(%q): not embedded", name)
		}

		file := name + ".schema.json"
		if !bytes.Equal(embedded, readFile(t, publishedDir+"/"+file)) {
			t.Errorf("%s: embedded copy differs from schemas/%s; run go run ./tools/gen/schemacopy", name, file)
		}

		if !bytes.Equal(embedded, readFile(t, designDir+"/"+file)) {
			t.Errorf("%s: embedded copy differs from docs/schemas/%s", name, file)
		}
	}
}

func TestRuleBypassPatternSchema(t *testing.T) {
	var doc map[string]any
	if err := yaml.Unmarshal(readFile(t, "../../rules/SCN-605.yaml"), &doc); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		operand any
		valid   bool
	}{
		{"bypass", []any{"bypass_flag"}, true},
		{"all patterns", true, true},
		{"unknown pattern", []any{"unknown_pattern"}, false},
		{"mixed unknown", []any{"bypass_flag", "unknown_pattern"}, false},
		{"empty", []any{}, false},
		{"scalar", "bypass_flag", false},
		{"false", false, false},
		{"null", nil, false},
		{"number", []any{1}, false},
		{"object", map[string]any{"bypass_flag": true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc["match"] = map[string]any{
				"subject": map[string]any{"kind": "command"},
				"where":   map[string]any{"path": "", "dangerous_command": tc.operand},
			}
			data, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if err := Validate(RuleV1, data); (err == nil) != tc.valid {
				t.Fatalf("valid = %v, want %v; error: %v", err == nil, tc.valid, err)
			}
		})
	}
}

// TestExamplesValidate validates the examples of docs/examples/scan/ and the guard status example
// against their schemas (acceptance criterion 2).
func TestExamplesValidate(t *testing.T) {
	t.Parallel()

	var upload struct {
		Scan json.RawMessage `json:"scan"`
	}
	if err := json.Unmarshal(readFile(t, examplesDir+"/upload-request.json"), &upload); err != nil {
		t.Fatal(err)
	}

	type example struct {
		schema string
		file   string
		doc    []byte
	}

	tests := []example{
		{ScanV1, "scan-result.json", readFile(t, examplesDir+"/scan-result.json")},
		{ScanV1, "upload-request.json member scan", upload.Scan},
		{ScanConfigV1, "scan.yaml", scanConfigExample(t)},
		{BaselineV1, "baseline.json", readFile(t, examplesDir+"/baseline.json")},
		{FeedV1, "feed.json", readFile(t, examplesDir+"/feed.json")},
		{LockV1, "secruna.lock", readFile(t, examplesDir+"/secruna.lock")},
		{GuardStatusV1, "guard-status.json", readFile(t, guardExamplesDir+"/guard-status.json")},
	}

	rules := glob(t, examplesDir+"/rules/*.yaml")
	if len(rules) == 0 {
		t.Fatal("docs/examples/scan/rules/ holds no rule file")
	}

	for _, file := range rules {
		tests = append(tests, example{RuleV1, filepath.Base(file), yamlFile(t, file)})
	}

	for _, tt := range tests {
		t.Run(tt.schema+"/"+tt.file, func(t *testing.T) {
			t.Parallel()

			if err := Validate(tt.schema, tt.doc); err != nil {
				t.Fatalf("Validate(%s, %s) = %v, want nil", tt.schema, tt.file, err)
			}

			t.Logf("valid against %s: %s", tt.schema, tt.file)
		})
	}
}

// TestUnknownMember: configuration documents are closed (SEC-9), so an unknown member is rejected
// with its pointer; the scan result is an open record (conventions §6), so
// it validates. Every closed document type the package doc names (scan-config,
// rule, baseline, lock) has an extra-key case (SEC-9 verification).
func TestUnknownMember(t *testing.T) {
	t.Parallel()

	scanConfig := scanConfigExample(t)

	var nested map[string]any
	if err := json.Unmarshal(scanConfig, &nested); err != nil {
		t.Fatal(err)
	}

	nested["suppress"].([]any)[0].(map[string]any)["x_unknown"] = true

	nestedDoc, err := json.Marshal(nested)
	if err != nil {
		t.Fatal(err)
	}

	baseline := readFile(t, examplesDir+"/baseline.json")

	var baselineNested map[string]any
	if err := json.Unmarshal(baseline, &baselineNested); err != nil {
		t.Fatal(err)
	}

	baselineNested["entries"].([]any)[1].(map[string]any)["x_unknown"] = true

	baselineNestedDoc, err := json.Marshal(baselineNested)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		schema  string
		doc     []byte
		want    []Problem // nil: the document validates
		exactly bool      // the problems are exactly want, not only a superset
	}{
		{
			name:    "scan-config top level",
			schema:  ScanConfigV1,
			doc:     withMember(t, scanConfig, "x_unknown", true),
			want:    []Problem{{Pointer: "/x_unknown", Keyword: "additionalProperties"}},
			exactly: true,
		},
		{
			name:    "scan-config nested",
			schema:  ScanConfigV1,
			doc:     nestedDoc,
			want:    []Problem{{Pointer: "/suppress/0/x_unknown", Keyword: "additionalProperties"}},
			exactly: true,
		},
		{
			name:   "rule top level",
			schema: RuleV1,
			doc:    []byte(`{"schema":"secruna.rule/v1","x_unknown":true}`),
			want:   []Problem{{Pointer: "/x_unknown", Keyword: "additionalProperties"}},
		},
		{
			name:    "baseline top level",
			schema:  BaselineV1,
			doc:     withMember(t, baseline, "x_unknown", true),
			want:    []Problem{{Pointer: "/x_unknown", Keyword: "additionalProperties"}},
			exactly: true,
		},
		{
			name:    "baseline nested entry",
			schema:  BaselineV1,
			doc:     baselineNestedDoc,
			want:    []Problem{{Pointer: "/entries/1/x_unknown", Keyword: "additionalProperties"}},
			exactly: true,
		},
		{
			name:    "lock top level",
			schema:  LockV1,
			doc:     withMember(t, readFile(t, examplesDir+"/secruna.lock"), "x_unknown", true),
			want:    []Problem{{Pointer: "/x_unknown", Keyword: "additionalProperties"}},
			exactly: true,
		},
		{
			name:   "scan result is an open record",
			schema: ScanV1,
			doc:    withMember(t, readFile(t, examplesDir+"/scan-result.json"), "x_unknown", true),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := Validate(tt.schema, tt.doc)
			if tt.want == nil {
				if err != nil {
					t.Fatalf("Validate = %v, want nil", err)
				}

				return
			}

			var verr *ValidationError
			if !errors.As(err, &verr) {
				t.Fatalf("Validate = %v, want a *ValidationError", err)
			}

			if verr.Schema != tt.schema {
				t.Errorf("Schema = %q, want %q", verr.Schema, tt.schema)
			}

			if tt.exactly && !reflect.DeepEqual(verr.Problems, tt.want) {
				t.Errorf("Problems = %+v, want %+v", verr.Problems, tt.want)
			}

			for _, p := range tt.want {
				if !slices.Contains(verr.Problems, p) {
					t.Errorf("Problems = %+v, missing %+v", verr.Problems, p)
				}

				if !strings.Contains(err.Error(), p.Pointer) {
					t.Errorf("error %q does not name the pointer %s", err, p.Pointer)
				}
			}
		})
	}
}

// TestResultRoundTrip decodes scan-result.json into Result with unknown fields
// refused, marshals it and validates it again; the round trip keeps every
// member (acceptance criterion 4).
func TestResultRoundTrip(t *testing.T) {
	t.Parallel()

	orig := readFile(t, examplesDir+"/scan-result.json")

	dec := json.NewDecoder(bytes.NewReader(orig))
	dec.DisallowUnknownFields()

	var res Result
	if err := dec.Decode(&res); err != nil {
		t.Fatalf("decode into Result: %v", err)
	}

	if len(res.Findings) == 0 || len(res.Diagnostics) == 0 || len(res.NotAssessed) == 0 {
		t.Fatalf("decoded %d findings, %d diagnostics, %d not assessed; the example has all three",
			len(res.Findings), len(res.Diagnostics), len(res.NotAssessed))
	}

	out, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal Result: %v", err)
	}

	if err := Validate(ScanV1, out); err != nil {
		t.Fatalf("Validate(round trip) = %v, want nil", err)
	}

	var want, got any

	for _, d := range []struct {
		b []byte
		v *any
	}{{orig, &want}, {out, &got}} {
		dec := json.NewDecoder(bytes.NewReader(d.b))
		dec.UseNumber()

		if err := dec.Decode(d.v); err != nil {
			t.Fatal(err)
		}
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("round trip changed the document:\n got %s\nwant %s", out, orig)
	}
}

const (
	policyExamplesDir = "../../docs/examples/policy"
	guardExamplesDir  = "../../docs/examples/guard"
	bundleExamplesDir = "../../docs/examples/bundle"
	policyInvalidDir  = "testdata/policy-invalid"
)

func glob(t *testing.T, pattern string) []string {
	t.Helper()

	files, err := filepath.Glob(filepath.FromSlash(pattern))
	if err != nil {
		t.Fatal(err)
	}

	return files // sorted by filepath.Glob
}

// yamlToJSON converts one YAML document into JSON for Validate. A key
// repeated in one mapping is reported as the Problem "<pointer> duplicate_key"
// (POL-E001), because the JSON data model cannot hold it. This helper is test
// code: the p6 pass here proves only that the helper reports the duplicate.
// The production parser's refusal of p6 is TestParseInvalid in pkg/policy.
func yamlToJSON(doc []byte) ([]byte, *Problem, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(doc, &root); err != nil {
		return nil, nil, fmt.Errorf("parse: %w", err)
	}

	v, dup, err := yamlValue(&root, "")
	if err != nil || dup != nil {
		return nil, dup, err
	}

	out, err := json.Marshal(v)
	if err != nil {
		return nil, nil, fmt.Errorf("encode: %w", err)
	}

	return out, nil, nil
}

func yamlValue(n *yaml.Node, ptr string) (any, *Problem, error) {
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) != 1 {
			return nil, nil, errors.New("not exactly one YAML document")
		}

		return yamlValue(n.Content[0], ptr)
	case yaml.AliasNode:
		return yamlValue(n.Alias, ptr)
	case yaml.MappingNode:
		obj := make(map[string]any, len(n.Content)/2)

		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i].Value
			p := ptr + "/" + escape(key)

			if _, seen := obj[key]; seen {
				return nil, &Problem{Pointer: p, Keyword: "duplicate_key"}, nil
			}

			v, dup, err := yamlValue(n.Content[i+1], p)
			if err != nil || dup != nil {
				return nil, dup, err
			}

			obj[key] = v
		}

		return obj, nil, nil
	case yaml.SequenceNode:
		arr := make([]any, 0, len(n.Content))

		for i, c := range n.Content {
			v, dup, err := yamlValue(c, ptr+"/"+strconv.Itoa(i))
			if err != nil || dup != nil {
				return nil, dup, err
			}

			arr = append(arr, v)
		}

		return arr, nil, nil
	case yaml.ScalarNode:
		var v any
		if err := n.Decode(&v); err != nil {
			return nil, nil, fmt.Errorf("scalar at %s: %w", ptr, err)
		}

		return v, nil, nil
	default:
		return nil, nil, fmt.Errorf("unsupported YAML node kind %d at %s", n.Kind, ptr)
	}
}

// expectations reads the "# expect: <pointer> <keyword>" header lines of a
// malformed document; "(root)" is the empty pointer.
func expectations(t *testing.T, doc []byte) []Problem {
	t.Helper()

	var want []Problem

	for line := range strings.Lines(string(doc)) {
		rest, ok := strings.CutPrefix(line, "# expect: ")
		if !ok {
			continue
		}

		f := strings.Fields(rest)
		if len(f) != 2 {
			t.Fatalf("malformed expect line %q", line)
		}

		if f[0] == "(root)" {
			f[0] = ""
		}

		want = append(want, Problem{Pointer: f[0], Keyword: f[1]})
	}

	if len(want) == 0 {
		t.Fatal("no # expect: line")
	}

	return want
}

// TestGuardSchemas validates the policy examples and the decision records of
// docs/examples/policy/ and rejects the six malformed policies of
// testdata/policy-invalid/ with exactly the problems each names (policy-language
// A.14 row 1).
func TestGuardSchemas(t *testing.T) {
	t.Parallel()

	policies := glob(t, policyExamplesDir+"/*.yaml")
	decisions := glob(t, policyExamplesDir+"/decision-*.json")
	invalid := glob(t, policyInvalidDir+"/*.yaml")

	// The specification counts twelve policy examples; the design directory holds
	// thirteen (policy-language A.14 counts 11-user-exceptions.yaml too), and
	// every one of them is tested.
	if len(policies) != 13 || len(decisions) != 4 || len(invalid) != 6 {
		t.Fatalf("found %d policies, %d decisions, %d malformed documents; want 13, 4, 6",
			len(policies), len(decisions), len(invalid))
	}

	for _, file := range policies {
		t.Run("valid/"+filepath.Base(file), func(t *testing.T) {
			t.Parallel()

			doc, dup, err := yamlToJSON(readFile(t, file))
			if err != nil || dup != nil {
				t.Fatalf("yamlToJSON = %v, %v", dup, err)
			}

			if err := Validate(PolicyV1, doc); err != nil {
				t.Fatalf("Validate(%s) = %v, want nil", PolicyV1, err)
			}
		})
	}

	for _, file := range decisions {
		t.Run("valid/"+filepath.Base(file), func(t *testing.T) {
			t.Parallel()

			if err := Validate(DecisionV1, readFile(t, file)); err != nil {
				t.Fatalf("Validate(%s) = %v, want nil", DecisionV1, err)
			}
		})
	}

	for _, file := range invalid {
		t.Run("rejected/"+filepath.Base(file), func(t *testing.T) {
			t.Parallel()

			src := readFile(t, file)
			want := expectations(t, src)

			doc, dup, err := yamlToJSON(src)
			if err != nil {
				t.Fatalf("yamlToJSON = %v", err)
			}

			got := []Problem{}
			if dup != nil {
				got = append(got, *dup)
			} else {
				var verr *ValidationError
				if err := Validate(PolicyV1, doc); !errors.As(err, &verr) {
					t.Fatalf("Validate = %v, want a *ValidationError", err)
				}

				got = verr.Problems
			}

			if !reflect.DeepEqual(got, want) {
				t.Errorf("problems = %+v, want %+v", got, want)
			}
		})
	}
}

// TestGuardUnknownMember: record schemas (event, decision) ignore an unknown
// member; configuration schemas (policy, key set) reject it with its pointer
// (conventions §6 rule 2).
func TestGuardUnknownMember(t *testing.T) {
	t.Parallel()

	event, _, _ := bytes.Cut(readFile(t, guardExamplesDir+"/events-2026-11-22.jsonl"), []byte("\n"))

	policy, dup, err := yamlToJSON(readFile(t, policyExamplesDir+"/01-baseline.yaml"))
	if err != nil || dup != nil {
		t.Fatalf("yamlToJSON = %v, %v", dup, err)
	}

	unknown := []Problem{{Pointer: "/x_unknown", Keyword: "additionalProperties"}}

	tests := []struct {
		schema string
		doc    []byte
		want   []Problem // nil: the document validates
	}{
		{EventV1, event, nil},
		{DecisionV1, readFile(t, policyExamplesDir+"/decision-auto-default.json"), nil},
		{PolicyV1, policy, unknown},
		{KeysetV1, readFile(t, bundleExamplesDir+"/test-keyset.json"), unknown},
	}

	for _, tt := range tests {
		t.Run(tt.schema, func(t *testing.T) {
			t.Parallel()

			if err := Validate(tt.schema, tt.doc); err != nil {
				t.Fatalf("Validate(original) = %v, want nil", err)
			}

			err := Validate(tt.schema, withMember(t, tt.doc, "x_unknown", true))
			if tt.want == nil {
				if err != nil {
					t.Fatalf("Validate = %v, want nil", err)
				}

				return
			}

			var verr *ValidationError
			if !errors.As(err, &verr) || !reflect.DeepEqual(verr.Problems, tt.want) {
				t.Fatalf("Validate = %v, want exactly %+v", err, tt.want)
			}
		})
	}
}

// TestDecisionAgentHint: secruna.decision/v1 carries the deciding rule's agent_hint
// (guard-runtime §3.2): one line of 1 to 200 characters; anything else is rejected.
func TestDecisionAgentHint(t *testing.T) {
	t.Parallel()

	doc := readFile(t, policyExamplesDir+"/decision-auto-default.json")
	for _, tc := range []struct {
		hint any
		ok   bool
	}{
		{"If the task needs a credential, ask the user to provide it through an environment variable.", true},
		{strings.Repeat("x", 200), true},
		{strings.Repeat("x", 201), false},
		{"", false},
		{"first line\nsecond line", false},
		{"first line\rsecond line", false},
		{7, false},
	} {
		if err := Validate(DecisionV1, withMember(t, doc, "agent_hint", tc.hint)); (err == nil) != tc.ok {
			t.Errorf("agent_hint %v: Validate = %v, want valid = %v", tc.hint, err, tc.ok)
		}
	}
}
