// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// inventoryClients scans repo in process and returns the client ids of the
// inventory, in the order of the result.
func inventoryClients(t *testing.T, repo string) []string {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	stdout, stderr, code := runCLI(t, "scan", repo, "--output", "json", "--today", "2026-12-03")
	if code > 1 || stderr != "" {
		t.Fatalf("scan: exit %d, stderr %s", code, stderr)
	}
	var res struct {
		Inventory struct {
			Clients []struct {
				Client string `json:"client"`
			} `json:"clients"`
		} `json:"inventory"`
	}
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatalf("decode: %v\n%s", err, stdout)
	}
	clients := []string{}
	for _, c := range res.Inventory.Clients {
		clients = append(clients, c.Client)
	}
	return clients
}

// TestScanInventoryFoundFiles checks that a configuration file makes its
// client present in the inventory when it was found, not only when it was
// read (FR-1.7; the inventory lists the configuration files found per
// unit), and that
// discovery's gemini id reaches the inventory as the schema's gemini-cli
// instead of being dropped. An empty repository is the negative control: no file, no
// client.
func TestScanInventoryFoundFiles(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"binary cursor file", map[string]string{".cursor/mcp.json": "{\x00}"}, []string{"cursor"}},
		{"oversized cursor file", map[string]string{".cursor/mcp.json": "{}" + strings.Repeat(" ", 1<<20)}, []string{"cursor"}},
		{"gemini only", map[string]string{".gemini/settings.json": "{}\n"}, []string{"gemini-cli"}},
		{"gemini instructions", map[string]string{"GEMINI.md": "# Notes\n"}, []string{"gemini-cli"}},
		{"cross-tool only", map[string]string{"Makefile": "test:\n\tgo test ./...\n"}, []string{}},
		{"empty repository", nil, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			files := map[string]string{".git/config": "[remote \"origin\"]\n\turl = https://github.com/acme/inventory.git\n"}
			for name, data := range tc.files {
				files[name] = data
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
			got := inventoryClients(t, repo)
			slices.Sort(got)
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("inventory clients (-want +got):\n%s", diff)
			}
		})
	}
}

// TestScanInventoryPublishTooling: the publish commands of repository scripts
// are in the inventory with the files that hold them, although the scripts
// belong to no client. A command of a workflow is not one of a script.
func TestScanInventoryPublishTooling(t *testing.T) {
	repo := t.TempDir()
	gitRepo(t, repo, "app")
	writeFile(t, filepath.Join(repo, "Makefile"), "release:\n\tnpm publish --tag acme-next\n")
	writeFile(t, filepath.Join(repo, "scripts", "release.sh"), "npm ci\nnpm publish\n")
	writeFile(t, filepath.Join(repo, ".github", "workflows", "ci.yml"),
		"on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: terraform apply\n")
	t.Setenv("HOME", t.TempDir())

	stdout, stderr, code := runCLI(t, "scan", repo, "--output", "json", "--today", "2026-12-03")
	if code > 1 {
		t.Fatalf("exit %d: %s", code, stderr)
	}

	var res struct {
		Inventory struct {
			Clients []struct {
				Client string `json:"client"`
			} `json:"clients"`
			Publish json.RawMessage `json:"publish_tooling"`
		} `json:"inventory"`
	}
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatal(err)
	}

	var got []map[string]any
	if err := json.Unmarshal(res.Inventory.Publish, &got); err != nil {
		t.Fatalf("publish_tooling %s: %v", res.Inventory.Publish, err)
	}

	want := []map[string]any{{
		"unit": "github.com/acme/app", "program": "npm", "subcommand": "publish", "sources": []any{"Makefile", "scripts/release.sh"},
	}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("publish_tooling (-want +got):\n%s", diff)
	}

	for _, c := range res.Inventory.Clients {
		if c.Client != "github-actions" {
			t.Errorf("a script made the client %q present", c.Client)
		}
	}
}
