// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/secruna/secruna/pkg/schema"
)

// ruleSchema is secruna.rule/v1 compiled once per process, with the settings
// of schema.Validate (draft 2020-12, no URL loader). schema.Validate compiles
// the schema on every call, which made it the largest cost of loading the
// catalogue; Parse uses this one first and asks schema.Validate only for a
// document it rejects, so the errors are those of schema.Validate.
var ruleSchema = sync.OnceValues(func() (*jsonschema.Schema, error) { //nolint:gochecknoglobals // process-wide compile cache of an embedded schema
	src, ok := schema.Source(schema.RuleV1)
	if !ok {
		return nil, schema.ErrUnknownSchema
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(src))
	if err != nil {
		return nil, err
	}
	url := "embedded:///" + schema.RuleV1 + ".schema.json"
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.UseLoader(noLoader{})
	if err := c.AddResource(url, doc); err != nil {
		return nil, err
	}
	return c.Compile(url)
})

// noLoader refuses every URL.
type noLoader struct{}

func (noLoader) Load(string) (any, error) {
	return nil, errors.New("rules: schema references are not loaded")
}

// validRule reports whether doc, exactly one JSON value, matches
// secruna.rule/v1. Any failure, the compile included, is false.
func validRule(doc []byte) bool {
	sch, err := ruleSchema()
	if err != nil || len(doc) > schema.MaxDocumentSize {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return false
	}
	return sch.Validate(v) == nil
}
