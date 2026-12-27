// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine_test

import (
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/engine/enginetest"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
)

const clientsExtraDir = "../../../testdata/fixtures/clients-extra"

// clientsExtraSecret is the value of {{secret:github_token:1}}, assembled so
// that no secret-shaped literal is stored.
const clientsExtraSecret = "gh" + "p_" + "0123456789abcdefghij" + "ABCDEFGHIJKLMNOP"

// probeFS records every file-system call of the user unit.
type probeFS struct {
	inner enginetest.DriveFS
	mu    sync.Mutex
	calls []string
}

func (p *probeFS) record(op, name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, op+" "+name)
}

func (p *probeFS) ReadDir(name string, n int) ([]fs.DirEntry, error) {
	p.record("readdir", name)
	return p.inner.ReadDir(name, n)
}

func (p *probeFS) Lstat(name string) (fs.FileInfo, error) {
	p.record("lstat", name)
	return p.inner.Lstat(name)
}

func (p *probeFS) Open(name string) (io.ReadCloser, error) {
	p.record("open", name)
	return p.inner.Open(name)
}

type extraInventory struct {
	Unit      string `json:"unit"`
	Client    string `json:"client"`
	Scope     string `json:"scope"`
	Path      string `json:"path"`
	Name      string `json:"name"`
	Transport string `json:"transport"`
	URL       string `json:"url"`
}

type extraFinding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Unit     string `json:"unit"`
	Client   string `json:"client"`
	Scope    string `json:"scope"`
	Path     string `json:"path"`
	Line     int    `json:"line"`
}

type extraGolden struct {
	Inventory []extraInventory `json:"inventory"`
	Findings  []extraFinding   `json:"findings"`
}

func extraFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(clientsExtraDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return []byte(strings.ReplaceAll(string(data), "{{secret:github_token:1}}", clientsExtraSecret))
}

func field(n model.Node, key string) string {
	for _, m := range n.Fields {
		if m.Key == key {
			s, _ := m.Value.Str()
			return s
		}
	}
	return ""
}

// inventoryClientID is the result schema's client id of a discovery client
// id, as the command line renames it for the inventory.
func inventoryClientID(id string) string {
	if id == "gemini" {
		return "gemini-cli"
	}
	return id
}

// TestClientsExtraGolden scans the clients-extra fixtures with scope all:
// the Gemini CLI and Amazon Q Developer files in a repository, the Gemini CLI
// user settings, Windsurf and Claude Desktop under an injected macOS home. Every
// server is in the inventory with its client and scope, the literal token
// yields SCN-501, and the user unit opens no file outside the listed exact
// paths (file-open probe; FR-1.3, US-2.12).
func TestClientsExtraGolden(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}

	repo := filepath.Join(t.TempDir(), "app")
	for p, src := range map[string]string{
		".gemini/settings.json": "gemini-project-settings.json",
		".amazonq/mcp.json":     "amazonq-mcp.json",
	} {
		full := filepath.Join(repo, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, extraFixture(t, src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}

	const home = "Volumes/Data/alice"
	user := fstest.MapFS{
		home + "/.gemini/settings.json":                                         {Data: extraFixture(t, "gemini-user-settings.json")},
		home + "/.codeium/windsurf/mcp_config.json":                             {Data: extraFixture(t, "windsurf-mcp-config.json")},
		home + "/Library/Application Support/Claude/claude_desktop_config.json": {Data: extraFixture(t, "claude-desktop-config.json")},
		// Decoys beside the client files: never listed, statted or opened.
		home + "/.gemini/oauth_creds.json":                  {Data: []byte("{}")},
		home + "/.aws/credentials":                          {Data: []byte("[default]\n")},
		home + "/.openclaw/openclaw.json":                   {Data: []byte("{}")},
		home + "/Library/Application Support/Claude/x.json": {Data: []byte("{}")},
	}
	probe := &probeFS{inner: enginetest.DriveFS{FS: user}}
	res, err := engine.Scan(t.Context(), engine.Options{
		Paths: []string{repo}, Scope: "all", Rules: set, Home: "/" + home,
		User: &engine.UserEnv{
			Env: paths.Env{OS: "darwin", Home: "/" + home, LookupEnv: func(string) (string, bool) { return "", false }, Exists: probe.inner.IsDir},
			FS:  probe,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Complete {
		t.Fatalf("incomplete: %s", res.IncompleteReason)
	}

	var got extraGolden
	for _, n := range res.Nodes {
		if n.Kind == "mcp_server" {
			got.Inventory = append(got.Inventory, extraInventory{
				Unit: n.Unit, Client: inventoryClientID(n.Client), Scope: string(n.Scope), Path: n.File,
				Name: field(n, "name"), Transport: field(n, "transport"), URL: field(n, "url"),
			})
		}
	}
	slices.SortFunc(got.Inventory, func(a, b extraInventory) int {
		return strings.Compare(a.Unit+"\x00"+a.Path+"\x00"+a.Name, b.Unit+"\x00"+b.Path+"\x00"+b.Name)
	})
	for _, f := range res.Findings {
		if strings.HasPrefix(f.RuleID, "SCN-5") {
			got.Findings = append(got.Findings, extraFinding{
				Rule: f.RuleID, Severity: f.Severity, Unit: f.Unit, Client: f.Client, Scope: f.Scope,
				Path: f.Location.Path, Line: f.Location.StartLine,
			})
		}
	}

	var want extraGolden
	if err := json.Unmarshal(extraFixture(t, "expected.json"), &want); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("inventory and SCN-5xx findings (-want +got):\n%s", diff)
	}

	// File-open probe: the client files are opened by their exact paths; no
	// call names a decoy or lists a client directory.
	var opened []string
	for _, call := range probe.calls {
		op, p, _ := strings.Cut(call, " ")
		if op == "open" {
			opened = append(opened, p)
		}
		for _, decoy := range []string{"oauth_creds.json", "/.aws/credentials", "/.openclaw/", "/Claude/x.json"} {
			if strings.Contains(p, decoy) {
				t.Errorf("file-system call names a file outside the listed paths: %s", call)
			}
		}
		if op == "readdir" && slices.ContainsFunc([]string{"/.gemini", "/.codeium", "/.aws", "/Claude"}, func(d string) bool { return strings.Contains(p+"/", d+"/") }) {
			t.Errorf("client directory listed: %s", call)
		}
	}
	slices.Sort(opened)
	wantOpened := []string{
		"/" + home + "/.codeium/windsurf/mcp_config.json",
		"/" + home + "/.gemini/settings.json",
		"/" + home + "/Library/Application Support/Claude/claude_desktop_config.json",
	}
	if diff := cmp.Diff(wantOpened, opened); diff != "" {
		t.Errorf("user files opened (-want +got):\n%s", diff)
	}
}

// TestGeminiSystemSettingsModel: the Gemini CLI settings an administrator
// deploys give MCP servers with scope managed, and a literal token in them
// yields SCN-501.
func TestGeminiSystemSettingsModel(t *testing.T) {
	const home, path = "Volumes/Data/alice", "Library/Application Support/GeminiCli/settings.json"
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	fsys := enginetest.DriveFS{FS: fstest.MapFS{
		home: {Mode: fs.ModeDir | 0o755},
		path: {Data: extraFixture(t, "gemini-project-settings.json")},
	}}
	res, err := engine.Scan(t.Context(), engine.Options{
		Scope: "user", Rules: set, Home: "/" + home,
		User: &engine.UserEnv{
			Env: paths.Env{OS: "darwin", Home: "/" + home, LookupEnv: func(string) (string, bool) { return "", false }, Exists: fsys.IsDir},
			FS:  fsys,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, n := range res.Nodes {
		if n.Kind == "mcp_server" {
			got = append(got, strings.Join([]string{n.Client, string(n.Scope), n.File, field(n, "name")}, " "))
		}
	}
	for _, f := range res.Findings {
		if f.RuleID == "SCN-501" {
			got = append(got, strings.Join([]string{f.RuleID, f.Client, f.Scope, f.Location.Path}, " "))
		}
	}
	want := []string{"gemini managed /" + path + " issues", "SCN-501 gemini-cli managed /" + path}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("managed Gemini CLI servers and findings (-want +got):\n%s", diff)
	}
}
