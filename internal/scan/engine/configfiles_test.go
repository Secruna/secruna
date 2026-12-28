// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestScanConfigFilesFound checks that Result.ConfigFiles lists every
// configuration file that discovery found, also one it refused or could not
// parse, so its client stays in the inventory (FR-1.7; project decision:
// "the configuration files found per unit").
// The refusal itself stays a diagnostic. A repository without the file is
// the negative control: nothing found, nothing listed.
func TestScanConfigFilesFound(t *testing.T) {
	want := []ConfigFile{{Unit: "github.com/acme/found", Client: "cursor", Scope: "project", Path: ".cursor/mcp.json"}}
	for _, tc := range []struct {
		name, content, diag string
		want                []ConfigFile
	}{
		{"read", "{}\n", "", want},
		{"oversized", "{}" + strings.Repeat(" ", 6<<20), "file_too_large", want},
		{"binary", "{\x00}", "binary_file", want},
		{"absent", "", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			files := map[string]string{".git/config": "[remote \"origin\"]\n\turl = https://github.com/acme/found.git\n"}
			if tc.content != "" {
				files[".cursor/mcp.json"] = tc.content
			}
			for name, data := range files {
				p := filepath.Join(repo, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			res, err := Scan(t.Context(), Options{Paths: []string{repo}})
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tc.want, res.ConfigFiles); diff != "" {
				t.Errorf("config files (-want +got):\n%s", diff)
			}
			var codes []string
			for _, d := range res.Diagnostics {
				codes = append(codes, d.Code)
			}
			if tc.diag != "" && !strings.Contains(strings.Join(codes, " "), tc.diag) {
				t.Errorf("diagnostics %v, want %s", codes, tc.diag)
			}
		})
	}
}

// TestScanConfigFilesInventoryOnly checks that the repository files that Scan
// only inventories (.cursorignore and each Codex rules file) are listed one
// by one for their client, so that their presence and number are in the
// inventory, and that they give no finding and no diagnostic.
func TestScanConfigFilesInventoryOnly(t *testing.T) {
	repo := t.TempDir()
	for name, data := range map[string]string{
		".git/config":              "[remote \"origin\"]\n\turl = https://github.com/acme/found.git\n",
		".cursorignore":            "dist/\n",
		".codex/rules/build.rules": "prefix_rule(pattern=[\"make\"], decision=\"allow\")\n",
		".codex/rules/team.rules":  "not ( starlark",
		".codex/rules/notes.txt":   "not a rules file\n",
	} {
		p := filepath.Join(repo, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Scan(t.Context(), Options{Paths: []string{repo}})
	if err != nil {
		t.Fatal(err)
	}
	file := func(client, path string) ConfigFile {
		return ConfigFile{Unit: "github.com/acme/found", Client: client, Scope: "project", Path: path}
	}
	want := []ConfigFile{
		file("codex", ".codex/rules/build.rules"), file("codex", ".codex/rules/team.rules"), file("cursor", ".cursorignore"),
	}
	if diff := cmp.Diff(want, res.ConfigFiles); diff != "" {
		t.Errorf("config files (-want +got):\n%s", diff)
	}
	if len(res.Findings) != 0 || len(res.Diagnostics) != 0 {
		t.Errorf("findings %v, diagnostics %v; want none", res.Findings, res.Diagnostics)
	}
}
