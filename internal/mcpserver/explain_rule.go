// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpserver

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/secruna/secruna/internal/scan/rules"
)

// The schemas of scan-engine §10.3.
const (
	ruleInput  = `{"type":"object","additionalProperties":false,"properties":{"rule_id":{"type":"string","pattern":"^[A-Z][A-Z0-9]{1,9}-[0-9]{3,5}$"}},"required":["rule_id"]}`
	ruleOutput = `{"type":"object","properties":{"id":{"type":"string"},"title":{"type":"string"},"target":{"type":"string"},"severity":{"type":"string"},"confidence":{"type":"string"},"asi":{"type":"array","items":{"type":"string"}},"checks":{"type":"string"},"rationale":{"type":"string"},"false_positives":{"type":"string"},"remediation":{"type":"string"},"references":{"type":"array","items":{"type":"string"}}},"required":["id","title","checks","remediation"]}`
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
	references := make([]string, 0, len(r.References))

	for _, ref := range r.References {
		references = append(references, ref.URL)
	}

	return result(map[string]any{
		"id": r.ID, "title": r.Title, "target": r.Target, "severity": r.Severity.Default, "confidence": r.Confidence,
		"asi": append([]string{}, r.ASI...), "checks": r.Description.Checks, "rationale": r.Description.Rationale,
		"false_positives": r.Description.FalsePositives, "remediation": r.Remediation, "references": references,
	}, fmt.Sprintf("Rule %s: %s.", r.ID, r.Title))
}
