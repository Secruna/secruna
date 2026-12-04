// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"testing"
)

// tableSchemaFile is the published schema of the table (conventions §6),
// a byte-for-byte copy of the design copy under docs/schemas/
// that pkg/schema TestEmbeddedSchemasAreThePublishedCopies compares.
const tableSchemaFile = "../../schemas/classify-table-v1.schema.json"

// builtinDocument returns the embedded table as a JSON value and its schema.
func builtinDocument(t *testing.T) (doc, schema any) {
	t.Helper()
	data, err := os.ReadFile("table.yaml")
	if err != nil {
		t.Fatalf("read table.yaml: %v", err)
	}
	text, err := yamlToJSON(data)
	if err != nil {
		t.Fatalf("yamlToJSON: %v", err)
	}
	if err := json.Unmarshal(text, &doc); err != nil {
		t.Fatalf("the table as JSON: %v", err)
	}
	data, err = os.ReadFile(filepath.FromSlash(tableSchemaFile))
	if err != nil {
		t.Fatalf("read the schema: %v", err)
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatalf("the schema: %v", err)
	}
	return doc, schema
}

// TestBuiltinTableIsValidAgainstItsSchema: the embedded table has no schema
// violation, and the same check reports a table that was broken on purpose.
func TestBuiltinTableIsValidAgainstItsSchema(t *testing.T) {
	t.Parallel()
	doc, schema := builtinDocument(t)
	if v := violations(schema, doc, "$"); len(v) != 0 {
		t.Fatalf("%d schema violations, the first: %s", len(v), v[0])
	}
	breaks := map[string]func(root map[string]any){
		"unknown member":   func(r map[string]any) { r["surprise"] = true },
		"missing member":   func(r map[string]any) { delete(r, "programs") },
		"wrong schema":     func(r map[string]any) { r["schema"] = "secruna.classify-table/v2" },
		"version zero":     func(r map[string]any) { r["version"] = 0.0 },
		"version fraction": func(r map[string]any) { r["version"] = 1.5 },
		"wrong type":       func(r map[string]any) { r["deploy_words"] = "deploy" },
		"unknown class":    func(r map[string]any) { program(r, 0)["default"] = "harmless" },
		"entry without id": func(r map[string]any) { delete(entry(r, 0), "id") },
		"bad entry id":     func(r map[string]any) { entry(r, 0)["id"] = "Git Read" },
		"unknown entry member": func(r map[string]any) {
			entry(r, 0)["klass"] = "read"
		},
		"repeated tag":      func(r map[string]any) { entry(r, 2)["tags"] = []any{"network", "network"} },
		"alias and entries": func(r map[string]any) { program(r, 0)["alias_of"] = "gh" },
		"destination without host or word": func(r map[string]any) {
			delete(r["api_destinations"].([]any)[0].(map[string]any), "host")
		},
	}
	for name, mutate := range breaks {
		broken, _ := builtinDocument(t)
		mutate(broken.(map[string]any))
		if len(violations(schema, broken, "$")) == 0 {
			t.Errorf("%s: the schema check reports nothing", name)
		}
	}
}

func program(root map[string]any, i int) map[string]any {
	return root["programs"].([]any)[i].(map[string]any)
}

// entry returns entry e of the first program (git).
func entry(root map[string]any, e int) map[string]any {
	return program(root, 0)["entries"].([]any)[e].(map[string]any)
}

// TestEveryExpressionCompilesAsRE2: no regular expression of the table fails
// to compile with Go regexp, which accepts RE2 syntax only
// (guard-classification §1 rule 3 and §10).
func TestEveryExpressionCompilesAsRE2(t *testing.T) {
	t.Parallel()
	doc, _ := builtinDocument(t)
	members := []string{"script_matches", "sql_matches", "any_arg_matches", "any_word_matches", "path", "body_matches"}
	n := 0
	var walk func(v any, key string)
	walk = func(v any, key string) {
		switch v := v.(type) {
		case map[string]any:
			for k, child := range v {
				walk(child, k)
			}
		case []any:
			for _, child := range v {
				walk(child, "")
			}
		case string:
			if slices.Contains(members, key) {
				n++
				if _, err := regexp.Compile(v); err != nil {
					t.Errorf("%s %q: %v", key, v, err)
				}
			}
		}
	}
	walk(doc, "")
	if n < 33 {
		t.Fatalf("%d expressions found in the table, want at least 33", n)
	}
	if err := builtinTable(t).Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

// violations checks v against the subset of JSON Schema 2020-12 that the
// table schema uses. A keyword outside that subset is itself a violation, so
// that a schema change cannot make the check vacuous.
func violations(schema, v any, at string) []string {
	s, ok := schema.(map[string]any)
	if !ok {
		return []string{at + ": the schema is not an object"}
	}
	var out []string
	bad := func(format string, args ...any) { out = append(out, at+": "+fmt.Sprintf(format, args...)) }
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		rule := s[k]
		switch k {
		case "$schema", "$id", "title", "description", "properties", "additionalProperties":
		case "type":
			names, isList := rule.([]any)
			if !isList {
				names = []any{rule}
			}
			if !slices.ContainsFunc(names, func(n any) bool { return hasType(v, n) }) {
				bad("is not of type %v", rule)
			}
		case "const":
			if !reflect.DeepEqual(v, rule) {
				bad("is not the constant")
			}
		case "enum":
			if !slices.ContainsFunc(rule.([]any), func(e any) bool { return reflect.DeepEqual(v, e) }) {
				bad("is not in the enumeration")
			}
		case "minimum":
			if f, isNum := v.(float64); isNum && f < rule.(float64) {
				bad("is below the minimum")
			}
		case "pattern":
			if str, isStr := v.(string); isStr && !regexp.MustCompile(rule.(string)).MatchString(str) {
				bad("does not match %s", rule)
			}
		case "required":
			if m, isMap := v.(map[string]any); isMap {
				for _, name := range rule.([]any) {
					if _, has := m[name.(string)]; !has {
						bad("has no member %s", name)
					}
				}
			}
		case "items":
			if list, isList := v.([]any); isList {
				for i, item := range list {
					out = append(out, violations(rule, item, fmt.Sprintf("%s[%d]", at, i))...)
				}
			}
		case "uniqueItems":
			if list, isList := v.([]any); isList && rule == true {
				for i := range list {
					if slices.ContainsFunc(list[:i], func(e any) bool { return reflect.DeepEqual(e, list[i]) }) {
						bad("repeats item %d", i)
					}
				}
			}
		case "not":
			if len(violations(rule, v, at)) == 0 {
				bad("matches what the schema forbids")
			}
		case "anyOf":
			if !slices.ContainsFunc(rule.([]any), func(alt any) bool { return len(violations(alt, v, at)) == 0 }) {
				bad("matches no alternative")
			}
		default:
			bad("the schema keyword %s is not supported by this test", k)
		}
	}
	m, isMap := v.(map[string]any)
	if !isMap {
		return out
	}
	props, _ := s["properties"].(map[string]any)
	for name, child := range m {
		switch sub, known := props[name]; {
		case known:
			out = append(out, violations(sub, child, at+"."+name)...)
		case s["additionalProperties"] == false:
			bad("has the unknown member %s", name)
		case s["additionalProperties"] != nil && s["additionalProperties"] != true:
			out = append(out, violations(s["additionalProperties"], child, at+"."+name)...)
		}
	}
	return out
}

func hasType(v, name any) bool {
	switch name {
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "integer":
		f, ok := v.(float64)
		return ok && f == math.Trunc(f)
	case "number":
		_, ok := v.(float64)
		return ok
	case "null":
		return v == nil
	}
	return false
}
