// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"bytes"
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
	builtin "github.com/secruna/secruna/rules"
)

// TestRuleSchemaAgreesWithValidate: the once-compiled rule schema accepts
// exactly the documents schema.Validate accepts, for every built-in rule and
// for broken variants of an example. The broken variants are the negative
// control: a validator that accepts everything fails here.
func TestRuleSchemaAgreesWithValidate(t *testing.T) {
	t.Parallel()

	var docs [][]byte
	names, err := fs.Glob(builtin.Files, "SCN-*.yaml")
	if err != nil || len(names) == 0 {
		t.Fatalf("built-in rules: %d, %v", len(names), err)
	}
	for _, name := range names {
		data, err := fs.ReadFile(builtin.Files, name)
		if err != nil {
			t.Fatal(err)
		}
		docs = append(docs, data)
	}

	src := readFile(t, filepath.Join("testdata", "examples", "SCN-501.yaml"))
	broken := [][2]string{
		{"id: SCN-501\n", ""},                                 // required member absent
		{"id: SCN-501\n", "id: 501\n"},                        // wrong type
		{"confidence: high\n", "confidence: certain\n"},       // value outside the enum
		{"target: mcp\n", "target: mcp\nunknown_member: 1\n"}, // additional property
		{"schema: secruna.rule/v1\n", "schema: secruna.rule/v9\n"},
	}
	for _, b := range broken {
		doc := bytes.Replace(src, []byte(b[0]), []byte(b[1]), 1)
		if bytes.Equal(doc, src) {
			t.Fatalf("variant %q does not change the example", b[0])
		}
		docs = append(docs, doc)
	}

	invalid := 0
	for i, data := range docs {
		doc, err := toJSON(data)
		if err != nil {
			t.Fatalf("document %d: %v", i, err)
		}
		want := schema.Validate(schema.RuleV1, doc) == nil
		if !want {
			invalid++
		}
		if got := validRule(doc); got != want {
			t.Errorf("document %d: validRule = %v, schema.Validate accepts = %v", i, got, want)
		}
	}
	if invalid != len(broken) {
		t.Fatalf("%d documents invalid, want the %d broken variants", invalid, len(broken))
	}
	for _, doc := range [][]byte{[]byte(`{} {}`), []byte(`{`), nil} {
		if validRule(doc) {
			t.Errorf("validRule(%q) = true, want false", doc)
		}
	}
}
