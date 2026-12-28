// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

func TestVerifyProduct(t *testing.T) {
	t.Parallel()
	_, r := builtinSet(t)
	for _, tc := range []struct {
		name, kind, want string
	}{
		{"ok-tp-untracked", KindTruePositive, ""},
		{"ok-tp-tracked", KindTruePositive, ""},
		{"ok-tn", KindTrueNegative, ""},
		// Negative controls use deliberately wrong goldens and malformed input.
		{"bad-severity", KindTruePositive, "severity"},
		{"bad-count", KindTruePositive, "findings, want"},
		{"bad-expected-empty", KindTruePositive, "true_positive case has no finding"},
		{"bad-tn-finding", KindTrueNegative, "true_negative case has"},
		{"bad-unparsed", KindTrueNegative, "not assessed"},
		{"bad-vacuous", KindTrueNegative, "tested nothing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := NewCase("testdata", r, rules.Test{Case: tc.name, Kind: tc.kind})
			work := t.TempDir()
			values, err := materialise(c.Dir, c.Seed, work, caseConfig{})
			if err != nil {
				t.Fatal(err)
			}
			err = VerifyProduct(t.Context(), c, work, values)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestVerifyProductUserScope: a case of scope user or all is scanned by
// engine.Scan through an injected operating system and file system that serve
// home/ and managed/, and by the harness, with the same result. The broken
// goldens are the negative controls.
func TestVerifyProductUserScope(t *testing.T) {
	t.Parallel()
	set, r := builtinSet(t)
	const (
		entry   = `{"mcpServers":{"acme":{"command":"acme-mcp","env":{"API_KEY":"{{secret:github_token:1}}"}}}}`
		finding = `{"rule_id":"SCN-501","severity":"high","location":{"path":"%PATH%"}}`
	)
	for _, tc := range []struct {
		name, config, file, path string
	}{
		{"linux home", "scope: user", "home/dot-cursor/mcp.json", "~/.cursor/mcp.json"},
		{"linux copilot", "{scope: user, os: linux}", "home/dot-copilot/mcp-config.json", "~/.copilot/mcp-config.json"},
		{"darwin app config", "{scope: user, os: darwin}", "home/Library/Application Support/Claude/claude_desktop_config.json", "~/Library/Application Support/Claude/claude_desktop_config.json"},
		{"windows app config", "{scope: user, os: windows}", "home/AppData/Roaming/Claude/claude_desktop_config.json", "~/AppData/Roaming/Claude/claude_desktop_config.json"},
		{"managed", "scope: user", "managed/etc/claude-code/managed-mcp.json", "/etc/claude-code/managed-mcp.json"},
		{"windows managed", "{scope: user, os: windows}", "managed/Program Files/ClaudeCode/managed-mcp.json", "C:/Program Files/ClaudeCode/managed-mcp.json"},
		{"all", "scope: all", "home/dot-cursor/mcp.json", "~/.cursor/mcp.json"},
	} {
		want := strings.ReplaceAll(finding, "%PATH%", tc.path)
		for _, golden := range []struct{ name, data, expected, want string }{
			{"match", entry, "[" + want + "]", ""},
			{"wrong severity", entry, "[" + strings.ReplaceAll(want, "high", "low") + "]", "severity"},
			{"missing finding", entry, "[" + want + "," + want + "]", "scan yields 1 findings, want 2"},
			{"unparsed file", "{", "[" + want + "]", "not assessed"},
		} {
			t.Run(tc.name+"/"+golden.name, func(t *testing.T) {
				t.Parallel()
				c := Case{Rule: r, Test: rules.Test{Case: "tp", Kind: KindTruePositive}, Dir: t.TempDir(), Seed: "SCN-501.tests/tp"}
				files := map[string]string{"case.yaml": tc.config, "expected.json": golden.expected, tc.file: golden.data}
				if tc.config == "scope: all" {
					files["tree/README.md"] = "acme"
				}
				for name, data := range files {
					if err := writeFile(filepath.Join(c.Dir, filepath.FromSlash(name)), []byte(data)); err != nil {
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
				err = VerifyProduct(t.Context(), c, work, values)
				if (golden.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), golden.want)) {
					t.Errorf("VerifyProduct = %v, want %q", err, golden.want)
				}
				// The harness, which checks every other rule, reads the same layouts.
				_, err = Verify(t.Context(), set, c, t.TempDir())
				if (golden.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), golden.want)) {
					t.Errorf("Verify = %v, want %q", err, golden.want)
				}
			})
		}
	}
}

// TestUnreadLocation: only the record of a location that no user scan of the
// operating system reads is accepted; any other record fails the case.
func TestUnreadLocation(t *testing.T) {
	t.Parallel()
	mdm := schema.NotAssessed{Unit: userUnit, Reason: discover.ReasonUnsupportedInMode, Detail: "MDM and registry policy sources"}
	if !unreadLocation("darwin", mdm) {
		t.Error("the record of the MDM policy row is refused")
	}
	for name, edit := range map[string]func(*schema.NotAssessed){
		"a rule":         func(n *schema.NotAssessed) { n.RuleID = "SCN-501" },
		"a file":         func(n *schema.NotAssessed) { n.Path = "~/.claude.json" },
		"another reason": func(n *schema.NotAssessed) { n.Reason = "input_unparsed" },
		"another detail": func(n *schema.NotAssessed) { n.Detail = "unknown" },
		"no detail":      func(n *schema.NotAssessed) { n.Detail = "" },
	} {
		n := mdm
		edit(&n)
		if unreadLocation("darwin", n) {
			t.Errorf("a record with %s is accepted", name)
		}
	}
}

// TestCaseFSConfined: every path the engine asks for resolves inside the
// materialised home/ and managed/; a file of the host is never found.
func TestCaseFSConfined(t *testing.T) {
	t.Parallel()
	work := t.TempDir()
	for _, name := range []string{"home/.cursor/mcp.json", "managed/etc/codex/config.toml", "outside"} {
		if err := writeFile(filepath.Join(work, filepath.FromSlash(name)), []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	host := filepath.Join(t.TempDir(), "host.json")
	if err := writeFile(host, []byte("x")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		os, name string
		found    bool
	}{
		{"linux", "/home/alice/.cursor/mcp.json", true},
		{"linux", "/etc/codex/config.toml", true},
		{"windows", `C:\Users\alice\.cursor\mcp.json`, true},
		{"linux", "/home/alice2/.cursor/mcp.json", false},
		{"linux", "/home/alice/../../outside", false},
		{"linux", "/../outside", false},
		{"linux", host, false},
	} {
		fsys := newCaseFS(work, tc.os)
		if _, err := fsys.Lstat(tc.name); (err == nil) != tc.found {
			t.Errorf("%s: Lstat(%s) = %v, want found %t", tc.os, tc.name, err, tc.found)
		}
		f, err := fsys.Open(tc.name)
		if (err == nil) != tc.found {
			t.Errorf("%s: Open(%s) = %v, want found %t", tc.os, tc.name, err, tc.found)
		}
		if err == nil {
			_ = f.Close()
		}
	}
}

// Unsupported cases must be refused before the engine could read host roots.
func TestVerifyProductRefusesOverrides(t *testing.T) {
	t.Parallel()
	_, r := builtinSet(t)
	for _, cfg := range []string{
		"env: {CI: 'true'}", "flags: [mcp_introspect]", "readonly_servers: [acme]",
		"accept_tag_pinning_for: [acme]", "config_changed: [.mcp.json]", "feed: {}",
		"expected_not_assessed: ['SCN-501: input_unparsed']",
		"container: true", "rules: [SCN-502]", "trusted_hosts: [example.com]",
		"trusted_marketplaces: [example.com]",
	} {
		t.Run(cfg, func(t *testing.T) {
			t.Parallel()
			c := Case{Rule: r, Dir: t.TempDir()}
			if err := writeFile(c.Dir+"/case.yaml", []byte(cfg)); err != nil {
				t.Fatal(err)
			}
			if err := VerifyProduct(t.Context(), c, "", nil); !errors.Is(err, ErrProductCaseUnsupported) {
				t.Fatalf("error = %v, want unsupported case", err)
			}
		})
	}
	if err := VerifyProduct(t.Context(), Case{}, "", nil); !errors.Is(err, errNoRule) {
		t.Fatalf("missing rule: %v", err)
	}
	c := Case{Rule: &rules.Rule{ID: "SCN-101"}}
	if err := VerifyProduct(t.Context(), c, "", nil); !errors.Is(err, ErrProductCaseUnsupported) {
		t.Fatalf("unsupported rule: %v", err)
	}
}
