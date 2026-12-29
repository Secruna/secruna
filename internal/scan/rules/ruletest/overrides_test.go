// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
)

func TestScanYAMLLists(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"trusted_hosts", "readonly_servers", "trusted_marketplaces", "accept_tag_pinning_for", "trusted_helpers"} {
		t.Run(key, func(t *testing.T) {
			value := "acme"
			if key == "trusted_hosts" {
				value = "example.com"
			}
			dir := t.TempDir()
			if err := writeFile(filepath.Join(dir, "case.yaml"), []byte("scan_yaml: {"+key+": ["+value+"]}")); err != nil {
				t.Fatal(err)
			}
			cfg, err := readCaseConfig(dir)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := scanConfig(cfg).Get(key)
			if want := `["` + value + `"]`; got.String() != want {
				t.Fatalf("%s = %s, want %s", key, got.String(), want)
			}
		})
	}
}

func TestScanYAMLInvalid(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		"null", "[]", "false", "{unknown: []}", "{readonly_servers: true}",
		"{readonly_servers: [acme, acme]}", "{trusted_hosts: [42]}",
		"{schema: unknown}", "{walk: {max_file_bytes: 1}}",
		"{walk: {max_depth: 2}}", "{walk: {unknown: true}}", "{rules: {exclude: ['*']}}",
		"{fail_on: high}", "{baseline: baseline.json}", "{lock: {verify: true}}",
		"{readonly_servers: [acme], readonly_servers: []}",
	} {
		t.Run(raw, func(t *testing.T) {
			dir := t.TempDir()
			if err := writeFile(filepath.Join(dir, "case.yaml"), []byte("scan_yaml: "+raw)); err != nil {
				t.Fatal(err)
			}
			if _, err := readCaseConfig(dir); err == nil {
				t.Fatal("invalid or unapplied scan_yaml accepted")
			}
		})
	}
	for _, key := range []string{"trusted_hosts", "readonly_servers", "trusted_marketplaces", "accept_tag_pinning_for"} {
		dir := t.TempDir()
		if err := writeFile(filepath.Join(dir, "case.yaml"), []byte(key+": []\nscan_yaml: {"+key+": []}")); err != nil {
			t.Fatal(err)
		}
		if _, err := readCaseConfig(dir); err == nil {
			t.Errorf("ambiguous %s accepted", key)
		}
	}
}

func TestScanYAMLSeverity(t *testing.T) {
	t.Parallel()
	plans := sourcePlans(t, "SCN-506")
	for _, tc := range []struct{ config, severity string }{
		{"", "medium"},
		{"scan_yaml: {readonly_servers: [acme]}", "info"},
	} {
		c := Case{Rule: plans[0].Rule, Test: rules.Test{Case: "tp", Kind: KindTruePositive}, Dir: t.TempDir()}
		for name, data := range map[string]string{
			"case.yaml":                     tc.config,
			"tree/dot-claude/settings.json": `{"permissions":{"allow":["mcp__acme__*"]}}`,
			"expected.json":                 `[{"rule_id":"SCN-506","severity":"` + tc.severity + `"}]`,
		} {
			if err := writeFile(filepath.Join(c.Dir, name), []byte(data)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := Verify(t.Context(), []*rules.Rule{c.Rule}, c, t.TempDir()); err != nil {
			t.Fatal(err)
		}
		// Negative control: an override must change the result, not just parse.
		if tc.config != "" {
			if err := writeFile(filepath.Join(c.Dir, "expected.json"), []byte(`[{"rule_id":"SCN-506","severity":"medium"}]`)); err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(t.Context(), []*rules.Rule{c.Rule}, c, t.TempDir()); err == nil || !strings.Contains(err.Error(), "severity") {
				t.Fatalf("wrong severity was not caught: %v", err)
			}
		}
	}
}

func TestScanYAMLWalk(t *testing.T) {
	t.Parallel()
	set, r := builtinSet(t)
	const entry = `{"mcpServers":{"acme":{"command":"acme-mcp","env":{"API_KEY":"{{secret:github_token:1}}"}}}}`
	const finding = `{"rule_id":"SCN-501","severity":"high","location":{"path":".mcp.json"}}`
	for _, tc := range []struct{ name, config, want string }{
		{"excluded", "scan_yaml: {walk: {exclude_paths: ['.cursor/**']}}", ""},
		{"no exclusion", "scan_yaml: {}", "findings, want 1"},
		{"file limit", "scan_yaml: {walk: {max_file_bytes: 1024}}", "not assessed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Case{Rule: r, Test: rules.Test{Case: "tp", Kind: KindTruePositive}, Dir: t.TempDir(), Seed: "SCN-501.tests/overrides"}
			for name, data := range map[string]string{
				"case.yaml": tc.config, "expected.json": "[" + finding + "]",
				"tree/dot-mcp.json":        entry,
				"tree/dot-cursor/mcp.json": entry + strings.Repeat(" ", 2048),
			} {
				if err := writeFile(filepath.Join(c.Dir, name), []byte(data)); err != nil {
					t.Fatal(err)
				}
			}
			cfg, err := readCaseConfig(c.Dir)
			if err != nil {
				t.Fatal(err)
			}
			work := t.TempDir()
			values, err := materialise(c.Dir, c.Seed, work, cfg)
			if err != nil {
				t.Fatal(err)
			}
			for name, err := range map[string]error{
				"harness": func() error { _, err := Verify(t.Context(), set, c, t.TempDir()); return err }(),
				"product": VerifyProduct(t.Context(), c, work, values),
			} {
				if (tc.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), tc.want) {
					t.Errorf("%s: %v, want %q", name, err, tc.want)
				}
			}
		})
	}
}
