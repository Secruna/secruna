// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// The schemas of scan-engine §10.3, with length limits on the strings.
const (
	listInput  = `{"type":"object","additionalProperties":false,"properties":{"scan_id":{"type":"string","maxLength":64},"severity":{"enum":["info","low","medium","high","critical"]},"rule_id":{"type":"string","maxLength":64},"path_glob":{"type":"string","maxLength":1024},"cursor":{"type":"string","maxLength":16},"limit":{"type":"integer","minimum":1,"maximum":100,"default":50}},"required":["scan_id"]}`
	listOutput = `{"type":"object","properties":{"findings":{"type":"array","items":{"type":"object","description":"Finding record of secruna.scan/v1"}},"next_cursor":{"type":["string","null"]}},"required":["findings","next_cursor"]}`
)

// maxPage is the size, in bytes of JSON, that the records of one
// list_findings page do not exceed, whatever limit asks for. Only a page of
// one record may be larger: a record is never dropped or cut.
const maxPage = 128 << 10

// addTools registers list_findings and explain_rule with the read-only
// annotations of scan_path (scan-engine §10.3), and the fixed texts of
// protocol errors.
func (s *server) addTools() error {
	s.mcp.AddReceivingMiddleware(fixedErrors)

	no := false

	for _, t := range []struct {
		name, description, input, output string
		run                              func(json.RawMessage, *jsonschema.Schema) *mcp.CallToolResult
	}{
		{"list_findings", "List findings of a previous scan_path call, optionally filtered. " + untrustedNote, listInput, listOutput, s.list},
		{"explain_rule", "Explain a Scan rule: what it checks, why it matters, false positives and remediation. " + untrustedNote, ruleInput, ruleOutput, s.explain},
	} {
		var input, output map[string]any
		if err := json.Unmarshal([]byte(t.input), &input); err != nil {
			return fmt.Errorf("mcp: %s input schema: %w", t.name, err)
		}

		if err := json.Unmarshal([]byte(t.output), &output); err != nil {
			return fmt.Errorf("mcp: %s output schema: %w", t.name, err)
		}

		c := jsonschema.NewCompiler()
		if err := c.AddResource(t.name, input); err != nil {
			return fmt.Errorf("mcp: %s input schema: %w", t.name, err)
		}

		validator, err := c.Compile(t.name)
		if err != nil {
			return fmt.Errorf("mcp: %s input schema: %w", t.name, err)
		}

		s.mcp.AddTool(&mcp.Tool{
			Name: t.name, Description: t.description, InputSchema: input, OutputSchema: output,
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: &no, IdempotentHint: true, OpenWorldHint: &no},
		}, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return t.run(req.Params.Arguments, validator), nil
		})
	}

	return nil
}

// decode validates the arguments of a tool call against its input schema
// and decodes them into args. Anything else is refused.
func decode(raw json.RawMessage, validator *jsonschema.Schema, args any) bool {
	var value any

	return len(raw) <= 64<<10 && json.Unmarshal(raw, &value) == nil && validator.Validate(value) == nil && json.Unmarshal(raw, args) == nil
}

// result is a successful tool result: the structured content and a text
// summary that starts with the data prefix.
func result(structured map[string]any, summary string) *mcp.CallToolResult {
	return &mcp.CallToolResult{StructuredContent: structured, Content: []mcp.Content{&mcp.TextContent{Text: dataPrefix + " " + summary}}}
}

// list is the tool list_findings: the redacted finding records of a kept
// scan, filtered by severity, rule id and a glob on the stored or the
// neutralised path (path.Match: "*" does not cross "/"), in pages of at most
// limit records and maxPage bytes. The cursor is the offset of the next page
// in the filtered list. Every string of a record is neutralised; the text
// summary holds counts and rule ids only (§10.3 rule 4).
func (s *server) list(raw json.RawMessage, validator *jsonschema.Schema) *mcp.CallToolResult {
	args := struct {
		ScanID   string `json:"scan_id"`
		Severity string `json:"severity"`
		RuleID   string `json:"rule_id"`
		PathGlob string `json:"path_glob"`
		Cursor   string `json:"cursor"`
		Limit    int    `json:"limit"`
	}{Limit: 50}
	if !decode(raw, validator, &args) {
		return toolError("invalid_arguments")
	}

	if _, err := path.Match(args.PathGlob, ""); err != nil {
		return toolError("invalid_arguments")
	}

	data, ok := s.lookup(args.ScanID)
	if !ok {
		return toolError("unknown_scan_id")
	}

	var scan struct {
		Findings []map[string]any `json:"findings"`
	}
	if json.Unmarshal(data, &scan) != nil {
		return toolError("scan_unavailable")
	}

	matched := slices.DeleteFunc(scan.Findings, func(f map[string]any) bool {
		loc, _ := f["location"].(map[string]any)
		file, _ := loc["path"].(string)
		// The glob may be written against the stored path or against the
		// neutralised path the client was shown, or be that shown path itself,
		// whose escapes and cut mark are not glob syntax.
		inGlob, _ := path.Match(args.PathGlob, file)
		if !inGlob {
			shown := neutralise(file)
			inGlob, _ = path.Match(args.PathGlob, shown)
			inGlob = inGlob || args.PathGlob == shown
		}

		return (args.Severity != "" && f["severity"] != args.Severity) || (args.RuleID != "" && f["rule_id"] != args.RuleID) || (args.PathGlob != "" && !inGlob)
	})

	start := 0
	if args.Cursor != "" {
		n, err := strconv.Atoi(args.Cursor)
		if err != nil || n < 1 || n >= len(matched) || strconv.Itoa(n) != args.Cursor {
			return toolError("invalid_arguments")
		}

		start = n
	}

	end := min(start+args.Limit, len(matched))
	findings := make([]any, 0, end-start)
	counts := map[string]int{}
	size := 0

	for i, f := range matched[start:end] {
		record := neutraliseValue(f)

		encoded, err := json.Marshal(record)
		if err != nil {
			return toolError("scan_unavailable")
		}

		// The page ends before the record that would exceed maxPage; the
		// cursor continues with it.
		if size += len(encoded); i > 0 && size > maxPage {
			end = start + i

			break
		}

		findings = append(findings, record)

		// Only an id of the rule id form reaches the text summary.
		if id, _ := f["rule_id"].(string); isRuleID(id) {
			counts[id]++
		}
	}

	var next any
	if end < len(matched) {
		next = strconv.Itoa(end)
	}

	ids := make([]string, 0, len(counts))
	for id, n := range counts {
		ids = append(ids, fmt.Sprintf(" %s: %d.", id, n))
	}

	slices.Sort(ids)

	return result(map[string]any{"findings": findings, "next_cursor": next},
		fmt.Sprintf("Findings: %d of %d.%s", len(findings), len(matched), strings.Join(ids, "")))
}

// isRuleID reports whether id has the form of a rule id (scan-engine §10.3, explain_rule):
// ^[A-Z][A-Z0-9]{1,9}-[0-9]{3,5}$. The form is written out and not a compiled expression in a package-level var,
// which would be initialisation work on every hook call of the binary (guard-runtime §2.1 rule 3).
func isRuleID(id string) bool {
	prefix, number, found := strings.Cut(id, "-")
	if !found || len(prefix) < 2 || len(prefix) > 10 || len(number) < 3 || len(number) > 5 {
		return false
	}

	if prefix[0] < 'A' || prefix[0] > 'Z' {
		return false
	}

	for i := 1; i < len(prefix); i++ {
		if c := prefix[i]; (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}

	for i := range len(number) {
		if number[i] < '0' || number[i] > '9' {
			return false
		}
	}

	return true
}
