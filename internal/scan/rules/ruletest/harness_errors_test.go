// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
)

// TestVerifyRefusesSubstitutedRule: Verify evaluates the built-in plan of a
// rule, so a rule passed in that differs from it (a negative control that
// mutates a rule in memory, a custom rule) is refused, never silently
// replaced by the built-in one.
func TestVerifyRefusesSubstitutedRule(t *testing.T) {
	t.Parallel()
	set, r := builtinSet(t)
	changed := *r
	changed.Title += " (changed)"
	tc := rules.Test{Case: "ok-tn", Kind: KindTrueNegative}
	c := NewCase("testdata", &changed, tc)
	c.Dir = NewCase("testdata", r, tc).Dir
	_, err := Verify(t.Context(), set, c, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "differs from its built-in plan") {
		t.Errorf("Verify of a changed rule = %v, want a refusal", err)
	}
	custom := *r
	custom.ID = "SCN-999"
	c.Rule = &custom
	if _, err := Verify(t.Context(), set, c, t.TempDir()); err == nil || !strings.Contains(err.Error(), "no built-in plan") {
		t.Errorf("Verify of a rule that is not built in = %v, want a refusal", err)
	}
}

// TestMaterialiseUnreadableTree: a tree that cannot be inspected for any
// reason but its absence is refused, not skipped.
func TestMaterialiseUnreadableTree(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// Every Lstat under a regular file fails with ENOTDIR, not ErrNotExist.
	// Windows reports such a path as absent; there a name that the file
	// system refuses (ERROR_INVALID_NAME) is the error that is no absence.
	dir := filepath.Join(file, "case")
	if runtime.GOOS == "windows" {
		dir = filepath.Join(filepath.Dir(file), "invalid<name", "case")
	}
	_, err := materialise(dir, "seed", t.TempDir(), caseConfig{Scope: "user"})
	if err == nil || !strings.Contains(err.Error(), "cannot read") {
		t.Errorf("materialise = %v, want an error naming the unreadable tree", err)
	}
}

// TestWalkConflictingRows: two discovery rows with the same pattern but other
// node kinds or keys are refused, so that the second never loses its kinds;
// the rows of the table itself have no such conflict.
func TestWalkConflictingRows(t *testing.T) {
	t.Parallel()
	row := func(nodes ...string) discover.Row {
		p := ".mcp.json"
		return discover.Row{
			Client: "claude-code", Scope: discover.FindingProject, Base: discover.BaseRepo,
			Path: discover.PerOS{Darwin: p, Linux: p, Windows: p}, Format: "json", Nodes: nodes,
		}
	}
	root := t.TempDir()
	if _, err := walk(t.Context(), root, nil, []discover.Row{row(parse.KindFile), row(parse.KindFile)}, ""); err != nil {
		t.Errorf("walk of two equal rows = %v, want nil", err)
	}
	_, err := walk(t.Context(), root, nil, []discover.Row{row(parse.KindFile, parse.KindMCPServer), row(parse.KindFile)}, "")
	if err == nil || !strings.Contains(err.Error(), "share the pattern") {
		t.Errorf("walk of conflicting rows = %v, want a refusal", err)
	}
	var repo []discover.Row
	for _, r := range discover.Table() {
		if r.Base == discover.BaseRepo {
			repo = append(repo, r)
		}
	}
	if _, err := walk(t.Context(), root, nil, repo, ""); err != nil {
		t.Errorf("walk of the repository rows = %v", err)
	}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, managed := range []bool{false, true} {
			if _, err := walk(t.Context(), root, nil, userRows(goos, managed), ""); err != nil {
				t.Errorf("walk of the user rows (%s, managed %v) = %v", goos, managed, err)
			}
		}
	}
}

// TestCodeownersUnreadable: a CODEOWNERS file the parser refuses (over the
// size limit) yields its path and no rules, so ownership is Unknown, never
// false.
func TestCodeownersUnreadable(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".github"), 0o750); err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("# padding line\n", parse.MaxCodeownersBytes/15+1)
	if err := os.WriteFile(filepath.Join(root, ".github", "CODEOWNERS"), []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, c := codeowners(root); p != ".github/CODEOWNERS" || c != nil {
		t.Errorf("codeowners = %q, %v; want the path and no rules", p, c)
	}
}

// TestVerifyRecordedTools: a case whose introspect/ holds anything but one
// complete tools/list response <server>.json per server of the case fails with
// the entry named, so that a recorded listing is never dropped silently. The
// same case with only introspect/acme.json passes, so each failure comes from
// the added entry.
func TestVerifyRecordedTools(t *testing.T) {
	t.Parallel()
	var cat rules.Catalogue
	set, err := cat.All() // SCN-510 is of a later release than the build's
	if err != nil {
		t.Fatalf("built-in rules: %v", err)
	}
	i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == "SCN-510" })
	if i < 0 {
		t.Fatal("SCN-510 is not a built-in rule")
	}
	const listing = `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"search","description":"Search."}]}}`
	for _, tc := range []struct {
		name, file, data string
		link             bool   // file is a symbolic link to acme.json
		want             string // "" passes
	}{
		{name: "one listing"},
		{name: "not a json file", file: "notes.txt", data: listing, want: "introspect/notes.txt: not a <server>.json file"},
		{name: "a directory", file: "nested.json/acme.json", data: listing, want: "introspect/nested.json: not a <server>.json file"},
		{name: "a symbolic link", file: "linked.json", link: true, want: "introspect/linked.json: not a regular file"},
		{name: "unknown server", file: "other.json", data: listing, want: `introspect/other.json: the case defines no MCP server "other"`},
		{name: "refused response", file: "acme.json", data: `{"jsonrpc":"2.0","id":2,"error":{"code":-32601}}`, want: "introspect/acme.json: rules: recorded tools/list response refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := NewCase("testdata", set[i], rules.Test{Case: "recorded", Kind: KindTrueNegative})
			c.Dir = t.TempDir()
			files := map[string]string{
				"case.yaml":            "description: recorded tools\nflags: [mcp_introspect]\n",
				"expected.json":        "[]\n",
				"tree/dot-mcp.json":    `{"mcpServers":{"acme":{"url":"https://mcp.example.com/mcp"}}}`,
				"introspect/acme.json": listing,
			}
			if tc.file != "" && !tc.link {
				files["introspect/"+tc.file] = tc.data
			}
			for name, data := range files {
				if err := writeFile(filepath.Join(c.Dir, filepath.FromSlash(name)), []byte(data)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.link {
				if err := os.Symlink("acme.json", filepath.Join(c.Dir, treeIntrospect, tc.file)); err != nil {
					t.Fatal(err)
				}
			}
			_, err := Verify(t.Context(), set, c, t.TempDir())
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("Verify = %v, want nil", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("Verify = %v, want an error naming %q", err, tc.want)
			}
		})
	}
}

// TestVerifyRecordedToolsEveryDefinition: when several configurations define
// a server of the same name, the recorded listing becomes tools of each
// definition, in one unit and across units, as introspection lists every
// definition of the inventory. The other server of the case gets none.
func TestVerifyRecordedToolsEveryDefinition(t *testing.T) {
	t.Parallel()
	var cat rules.Catalogue
	set, err := cat.All() // SCN-510 is of a later release than the build's
	if err != nil {
		t.Fatalf("built-in rules: %v", err)
	}
	i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == "SCN-510" })
	if i < 0 {
		t.Fatal("SCN-510 is not a built-in rule")
	}
	finding := func(scope, path string) string {
		return `{"rule_id":"SCN-510","severity":"high","confidence":"medium","scope":"` + scope +
			`","location":{"path":"` + path + `"},"evidence":{"server":"acme","tool":"search","hidden_chars":["tag"]}}`
	}
	c := NewCase("testdata", set[i], rules.Test{Case: "recorded", Kind: KindTruePositive})
	c.Dir = t.TempDir()
	const server = `{"mcpServers":{"acme":{"url":"https://mcp.example.com/mcp"},"mail":{"url":"https://mail.example.com/mcp"}}}`
	for name, data := range map[string]string{
		"case.yaml":                "description: one server name, three definitions\nscope: all\nflags: [mcp_introspect]\n",
		"tree/dot-mcp.json":        server,
		"tree/dot-cursor/mcp.json": server,
		"home/dot-cursor/mcp.json": server,
		"introspect/acme.json":     `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"search","description":"Search.\udb40\udc41"}]}}`,
		"expected.json": "[" + finding("project", ".cursor/mcp.json") + "," + finding("project", ".mcp.json") + "," +
			finding("user", "~/.cursor/mcp.json") + "]\n",
	} {
		if err := writeFile(filepath.Join(c.Dir, filepath.FromSlash(name)), []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Verify(t.Context(), set, c, t.TempDir()); err != nil {
		t.Errorf("Verify = %v, want a finding at each definition", err)
	}
}
