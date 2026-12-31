// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/secruna/secruna/internal/scan/rules"
)

// The schemas of scan-engine §10.3.
const (
	ruleInput  = `{"type":"object","additionalProperties":false,"properties":{"rule_id":{"type":"string","pattern":"^[A-Z][A-Z0-9]{1,9}-[0-9]{3,5}$"}},"required":["rule_id"]}`
	ruleOutput = `{"type":"object","properties":{
		"id":{"type":"string"},"title":{"type":"string"},"target":{"type":"string"},
		"severity":{"type":"string"},"confidence":{"type":"string"},
		"severity_cases":{"type":"array","items":{"type":"object","additionalProperties":false,
			"properties":{"id":{"type":"string"},"when":{"type":"object"},"severity":{"type":"string"},
			"confidence":{"type":"string"},"note":{"type":"string"}},"required":["id","when"]}},
		"data_lists":{"type":"array","items":{"type":"string"},"uniqueItems":true},
		"detector":{"type":"string"},"asi":{"type":"array","items":{"type":"string"}},
		"checks":{"type":"string"},"rationale":{"type":"string"},"false_positives":{"type":"string"},
		"remediation":{"type":"string"},"references":{"type":"array","items":{"type":"string"}}},
		"required":["id","title","checks","remediation","severity_cases","data_lists","detector"]}`
)

// explain is the tool explain_rule: the text of one rule of the embedded
// catalogue (FR-1.18), read offline. Nothing in it comes from a scanned
// repository. An id that is not in the catalogue is a tool error.
func (s *server) explain(raw json.RawMessage, validator *jsonschema.Schema) *mcp.CallToolResult {
	var args struct {
		RuleID string `json:"rule_id"`
	}
	if !decode(raw, validator, &args) {
		return toolError("invalid_arguments")
	}

	set, err := s.catalogue.Rules()
	if err != nil {
		return toolError("catalogue_unavailable")
	}

	i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == args.RuleID })
	if i < 0 {
		return toolError("unknown_rule")
	}

	r := set[i]
	lists, err := explainDataLists(r)
	if err != nil {
		return toolError("catalogue_unavailable")
	}
	references := make([]string, 0, len(r.References))

	for _, ref := range r.References {
		references = append(references, ref.URL)
	}

	return result(map[string]any{
		"id": r.ID, "title": r.Title, "target": r.Target, "severity": r.Severity.Default, "confidence": r.Confidence,
		"severity_cases": append([]rules.SeverityCase{}, r.Severity.Cases...), "data_lists": lists, "detector": r.Match.Detector,
		"asi": append([]string{}, r.ASI...), "checks": r.Description.Checks, "rationale": r.Description.Rationale,
		"false_positives": r.Description.FalsePositives, "remediation": r.Remediation, "references": references,
	}, fmt.Sprintf("Rule %s: %s.", r.ID, r.Title))
}

// explainDataLists matches the catalogue view: names in rule values plus
// lists required by its detector, in sorted order. Only embedded data is read.
func explainDataLists(r *rules.Rule) ([]string, error) {
	lists, err := rules.BuiltinDataLists()
	if err != nil {
		return nil, fmt.Errorf("load data lists: %w", err)
	}
	data, err := json.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("encode rule: %w", err)
	}
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode rule: %w", err)
	}
	names := []string{}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for _, value := range x {
				walk(value)
			}
		case []any:
			for _, value := range x {
				walk(value)
			}
		case string:
			for _, word := range strings.FieldsFunc(x, func(c rune) bool {
				return (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_'
			}) {
				if lists[word] != nil {
					names = append(names, word)
				}
			}
		}
	}
	walk(doc)
	required, err := explainDetectorLists(r.Match)
	if err != nil {
		return nil, err
	}
	names = append(names, required...)
	slices.Sort(names)
	return slices.Compact(names), nil
}

// explainDetectorLists also finds implicit requirements: a required list's
// removal makes the detector refuse otherwise valid parameters.
func explainDetectorLists(m rules.Match) ([]string, error) {
	if m.Detector == "" {
		return nil, nil
	}
	var params map[string]any
	if len(m.Params) > 0 {
		if err := json.Unmarshal(m.Params, &params); err != nil {
			return nil, fmt.Errorf("decode detector params: %w", err)
		}
	}
	all := map[string][]string{}
	for _, name := range rules.BuiltinListNames() {
		all[name] = rules.BuiltinListValues(name)
	}
	check := func(lists map[string][]string) error {
		f, ok := rules.BuiltinDetectors().Registry(rules.NewDataLists(lists)).Detectors[m.Detector]
		if !ok {
			return errors.New("unknown detector")
		}
		return f(params)
	}
	if err := check(all); err != nil {
		return nil, fmt.Errorf("check detector: %w", err)
	}
	var names []string
	for _, name := range rules.BuiltinListNames() {
		rest := maps.Clone(all)
		delete(rest, name)
		if check(rest) != nil {
			names = append(names, name)
		}
	}
	return names, nil
}
