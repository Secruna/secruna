// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/secruna/secruna/internal/platform/paths"
)

// memUserFS serves absolute paths of the target OS from a map: "/home/bob/x"
// is "home/bob/x", `C:\Profiles\bob\x` is "C/Profiles/bob/x".
type memUserFS struct{ m fstest.MapFS }

func (f memUserFS) key(name string) string {
	p := strings.ReplaceAll(name, `\`, "/")
	if len(p) >= 2 && p[1] == ':' {
		p = p[:1] + p[2:]
	}
	if p = strings.TrimPrefix(p, "/"); p == "" {
		return "."
	}
	return p
}

func (f memUserFS) ReadDir(name string, _ int) ([]fs.DirEntry, error) {
	return fs.ReadDir(f.m, f.key(name))
}

func (f memUserFS) Lstat(name string) (fs.FileInfo, error) { return fs.Stat(f.m, f.key(name)) }

func (f memUserFS) Open(name string) (io.ReadCloser, error) { return f.m.Open(f.key(name)) }

func (f memUserFS) isDir(name string) bool {
	fi, err := fs.Stat(f.m, f.key(name))
	return err == nil && fi.IsDir()
}

// extraAppConfig is the home-relative application configuration directory
// of goos (scan-engine §2.4, VS Code user directory parent).
func extraAppConfig(goos string) string {
	return map[string]string{"darwin": "Library/Application Support", "linux": ".config", "windows": "AppData/Roaming"}[goos]
}

// geminiSystemSettings is the absolute path of the Gemini CLI settings that
// an administrator deploys on goos.
func geminiSystemSettings(goos string) string {
	return map[string]string{
		"darwin":  "/Library/Application Support/GeminiCli/settings.json",
		"linux":   "/etc/gemini-cli/settings.json",
		"windows": "C:/ProgramData/gemini-cli/settings.json",
	}[goos]
}

// extraDecoys are files next to the client files that discovery must never
// open, stat or list: credentials, state and unlisted configuration.
func extraDecoys(goos string) []string {
	return []string{
		".gemini/oauth_creds.json", ".gemini/other.json", ".codeium/windsurf/installation_id",
		".aws/credentials", ".aws/amazonq/cli-agents/a.json", ".openclaw/openclaw.json",
		extraAppConfig(goos) + "/Claude/config.json",
	}
}

const extraMCP = `{"mcpServers": {"files": {"command": "npx", "args": ["-y", "@acme/files@1.0.0"]}}}`

// extraHome returns the user file system of goos: every client file of the
// more-clients rows, the decoys, and Claude Desktop also on Linux, where no
// path is documented and the file must not be read.
func extraHome(goos string) memUserFS {
	home := strings.TrimPrefix(strings.ReplaceAll(strings.Replace(fixtureHome(goos), ":", "", 1), `\`, "/"), "/")
	m := fstest.MapFS{}
	for _, p := range []string{
		".gemini/settings.json", ".codeium/windsurf/mcp_config.json", ".aws/amazonq/mcp.json",
		extraAppConfig(goos) + "/Claude/claude_desktop_config.json",
	} {
		m[home+"/"+p] = &fstest.MapFile{Data: []byte(extraMCP)}
	}
	m[memUserFS{}.key(geminiSystemSettings(goos))] = &fstest.MapFile{Data: []byte(extraMCP)}
	for _, p := range extraDecoys(goos) {
		m[home+"/"+p] = &fstest.MapFile{Data: []byte(extraMCP)}
	}
	// The VS Code user directory, so that its parent resolves as on a real
	// workstation.
	m[home+"/"+extraAppConfig(goos)+"/Code/User"] = &fstest.MapFile{Mode: fs.ModeDir | 0o755}
	return memUserFS{m}
}

// isExtraRow reports the rows of the more clients: Gemini CLI settings,
// Claude Desktop, Windsurf, Amazon Q Developer and OpenClaw.
func isExtraRow(r Row) bool {
	switch r.Client {
	case "claude-desktop", "windsurf":
		return true
	case "gemini":
		return strings.HasSuffix(r.Path.Linux, "settings.json")
	}
	return strings.Contains(r.Path.Linux, "amazonq/") || strings.HasPrefix(r.Path.Linux, ".openclaw/")
}

func extraRowsOfTable() []Row {
	return slices.DeleteFunc(Table(), func(r Row) bool { return !isExtraRow(r) })
}

func walkExtraUser(t *testing.T, goos string) (UserResult, *countingFS) {
	t.Helper()
	fsys := extraHome(goos)
	r, err := paths.New(paths.Env{
		OS: goos, Home: fixtureHome(goos),
		LookupEnv: func(string) (string, bool) { return "", false },
		Exists:    fsys.isDir,
	})
	if err != nil {
		t.Fatalf("paths.New: %v", err)
	}
	c := &countingFS{inner: fsys, denied: map[string]bool{}}
	res, err := walkUser(context.Background(), c, r, goos, extraRowsOfTable())
	if err != nil {
		t.Fatalf("walkUser: %v", err)
	}
	return res, c
}

// TestExtraClientUserPathsPerOS: the user-scope files of Gemini CLI,
// Windsurf, Amazon Q Developer and Claude Desktop are found at the paths of
// each operating system with their client and scope; Claude Desktop has no
// Linux path. The Gemini CLI system settings have scope managed. OpenClaw and
// the agent files of Amazon Q Developer are listed, not read, and reported as
// gaps.
func TestExtraClientUserPathsPerOS(t *testing.T) {
	t.Parallel()
	for _, goos := range []string{"darwin", "linux", "windows"} {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()
			res, _ := walkExtraUser(t, goos)
			u := func(client, p string) otherFound { return otherFound{p, client, FindingUser, "json", false} }
			want := []otherFound{
				u("gemini", "~/.gemini/settings.json"),
				u("windsurf", "~/.codeium/windsurf/mcp_config.json"),
				{geminiSystemSettings(goos), "gemini", FindingManaged, "json", false},
				u("generic", "~/.aws/amazonq/mcp.json"),
			}
			if goos != "linux" {
				want = slices.Insert(want, 0, u("claude-desktop", "~/"+extraAppConfig(goos)+"/Claude/claude_desktop_config.json"))
			}
			eq(t, "files", summariseOther(res.Files), want)
			eq(t, "not assessed", res.NotAssessedRecords, []NotAssessedRecord{
				{Reason: ReasonUnsupportedInMode, Detail: "Amazon Q Developer agent files"},
				{Reason: ReasonUnsupportedInMode, Detail: "OpenClaw MCP configuration"},
			})
			eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic(nil))
			eq(t, "complete", res.Complete, true)
		})
	}
}

// TestExtraClientUserExactPaths is the file-open probe of the user scope:
// every file-system call names one of the listed exact paths; no directory
// is listed and no decoy beside a client file is touched (FR-1.3).
func TestExtraClientUserExactPaths(t *testing.T) {
	t.Parallel()
	for _, goos := range []string{"darwin", "linux", "windows"} {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()
			_, c := walkExtraUser(t, goos)
			home := strings.ReplaceAll(fixtureHome(goos), `\`, "/")
			allowed := []string{
				home + "/.gemini/settings.json", home + "/.codeium/windsurf/mcp_config.json", home + "/.aws/amazonq/mcp.json",
				geminiSystemSettings(goos),
			}
			if goos != "linux" {
				allowed = append(allowed, home+"/"+extraAppConfig(goos)+"/Claude/claude_desktop_config.json")
			}
			opened := 0
			for _, call := range c.calls {
				op, p, _ := strings.Cut(call, " ")
				p = strings.ReplaceAll(p, `\`, "/")
				if op == "readdir" {
					t.Errorf("directory listed: %s", p)
				}
				if !slices.Contains(allowed, p) {
					t.Errorf("file-system call outside the listed exact paths: %s %s", op, p)
				}
				if op == "open" {
					opened++
				}
			}
			eq(t, "files opened", opened, len(allowed))
		})
	}
}

// TestExtraClientRepoExactPaths is the file-open probe of the repository
// walk: of the client directories only .gemini/settings.json and
// .amazonq/mcp.json are opened; Windsurf, OpenClaw and the other files in
// those directories are not.
func TestExtraClientRepoExactPaths(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, p := range []string{
		".gemini/settings.json", ".gemini/other.json", ".amazonq/mcp.json", ".amazonq/cli-agents/a.json",
		".codeium/windsurf/mcp_config.json", ".openclaw/openclaw.json", "claude_desktop_config.json.bak",
	} {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(extraMCP), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, c := walkCounted(t, WalkConfig{Patterns: RepoPatterns(Table())}, dir)
	p := func(client, path string) otherFound { return otherFound{path, client, FindingProject, "json", false} }
	// Walk order: depth-first, byte order of names.
	eq(t, "files", summariseOther(res.Files), []otherFound{p("generic", ".amazonq/mcp.json"), p("gemini", ".gemini/settings.json")})
	eq(t, "opened", c.ops("open"), []string{".amazonq/mcp.json", ".gemini/settings.json"})
}

// TestExtraClientRowsModelMCP: every read row of the more clients produces
// mcp_server nodes, so their servers enter the inventory and the shared
// SCN-5xx rules apply (US-2.12).
func TestExtraClientRowsModelMCP(t *testing.T) {
	t.Parallel()
	rows := extraRowsOfTable()
	if len(rows) != 10 {
		t.Fatalf("more-clients rows = %d, want 10", len(rows))
	}
	for _, r := range rows {
		if r.NotRead != "" {
			continue
		}
		eq(t, r.Client+" "+r.Path.Linux+r.Path.Darwin, r.Nodes, []string{"file", "mcp_server", "command"})
	}
}

// TestExtraClientSources: every path of the more-clients rows has the
// vendor documentation it was taken from recorded with it.
func TestExtraClientSources(t *testing.T) {
	t.Parallel()
	for _, r := range extraRowsOfTable() {
		src := SourceOf(r)
		if !strings.HasPrefix(src, "https://") {
			t.Errorf("%s %s: source %q is not an https URL", r.Client, r.Path, src)
		}
	}
}

// TestExtraClientSourcesInDocGo: the package documentation (doc.go) records
// every more-clients path on the same line as the URL it was taken from, so
// the discovery table's documentation and SourceOf cannot drift apart.
func TestExtraClientSourcesInDocGo(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("doc.go")
	if err != nil {
		t.Fatalf("read doc.go: %v", err)
	}
	lines := strings.Split(string(b), "\n")
	for _, s := range extraSources() {
		paths := slices.Compact(slices.Sorted(slices.Values([]string{s.path.Linux, s.path.Darwin, s.path.Windows})))
		for _, p := range paths {
			if p == "" {
				continue
			}
			found := slices.ContainsFunc(lines, func(l string) bool {
				return strings.Contains(l, p) && strings.Contains(l, s.url)
			})
			if !found {
				t.Errorf("doc.go has no line recording %s with its source %s", p, s.url)
			}
		}
	}
}
