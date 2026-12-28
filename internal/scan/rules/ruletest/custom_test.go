// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/secruna/secruna/internal/scan/rules"
)

// customCase writes the rule ACME-001, which flags an MCP server named
// internal-*, with one true positive whose case.yaml is config, and returns
// the case.
func customCase(t *testing.T, config string) Case {
	t.Helper()
	const rule = `schema: secruna.rule/v1
id: ACME-001
version: 1
title: Internal MCP server configured
target: mcp
priority: should
release: custom
asi: [ASI04]
confidence: high
severity: { default: medium }
description: { checks: "Internal MCP servers.", rationale: "They belong elsewhere.", false_positives: "None known." }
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
tests:
  - { case: tp-1-internal, kind: true_positive, description: internal server }
`
	set, err := rules.LoadCustom(fstest.MapFS{"ACME-001.yaml": {Data: []byte(rule)}}, ".", nil, rules.BuiltinRegistry())
	if err != nil {
		t.Fatalf("LoadCustom: %v", err)
	}
	c := NewCase(t.TempDir(), set[0], set[0].Tests[0])
	for name, content := range map[string]string{
		"case.yaml":         config,
		"expected.json":     `[{"rule_id": "ACME-001"}]`,
		"tree/dot-mcp.json": `{"mcpServers": {"internal-billing": {"command": "node", "args": ["server.js"]}}}`,
	} {
		file := filepath.Join(c.Dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

// TestVerifyCustomRefusesInputs: a case.yaml key that the product scan of a
// repository cannot take is refused, never ignored; without one the same case
// passes.
func TestVerifyCustomRefusesInputs(t *testing.T) {
	for _, tc := range []struct {
		name, config string
		want         error
	}{
		{"no override", "", nil},
		{"repository scope", "scope: repo\n", nil},
		{"user scope", "scope: user\n", errCustomCaseUnsupported},
		{"all scope", "scope: all\n", errCustomCaseUnsupported},
		{"os", "os: windows\n", errCustomCaseUnsupported},
		{"env", "env: { CI: \"true\" }\n", errCustomCaseUnsupported},
		{"container", "container: true\n", errCustomCaseUnsupported},
		{"trusted hosts", "trusted_hosts: [example.com]\n", errCustomCaseUnsupported},
		{"readonly servers", "readonly_servers: [docs]\n", errCustomCaseUnsupported},
		{"trusted marketplaces", "trusted_marketplaces: [acme/tools]\n", errCustomCaseUnsupported},
		{"flags", "flags: [mcp_introspect]\n", errCustomCaseUnsupported},
		{"tag pinning", "accept_tag_pinning_for: [acme/tool]\n", errCustomCaseUnsupported},
		{"feed", "feed: {}\n", errCustomCaseUnsupported},
		{"config changed", "config_changed: [.mcp.json]\n", errCustomCaseUnsupported},
		{"scan walk", "scan_yaml: {walk: {exclude_paths: ['*.json']}}\n", errCustomCaseUnsupported},
		{"scan helpers", "scan_yaml: {trusted_helpers: [acme]}\n", errCustomCaseUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := customCase(t, tc.config)
			if err := VerifyCustom(t.Context(), []*rules.Rule{c.Rule}, c, t.TempDir()); !errors.Is(err, tc.want) {
				t.Errorf("VerifyCustom = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestVerifyCustomRefusesIntrospection(t *testing.T) {
	c := customCase(t, "")
	dir := filepath.Join(c.Dir, "introspect")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "internal-billing.json"), []byte(`{"tools":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	err := VerifyCustom(t.Context(), []*rules.Rule{c.Rule}, c, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "introspect/") {
		t.Fatalf("VerifyCustom = %v, want refusal naming introspect/", err)
	}
}
