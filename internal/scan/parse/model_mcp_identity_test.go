// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/mcpid"
)

// rotatedSecret is syntheticSecret after a rotation: the same pattern,
// another value, assembled so that no secret-shaped literal is stored.
const rotatedSecret = "gh" + "p_" + "ZYXWVUTSRQPONMLK" + "9876543210jihgfedcba"

// identityFields are the fields ModelMCPServers adds to a node of
// ModelMCPFile; it also replaces package.
func identityFields() []string {
	return []string{"launch_canonical", "entry_sha256", "repo_local", "feed_matches"}
}

// produceServers runs ModelMCPServers on one file with the units of
// produceMCPFile.
func produceServers(f mcpClientFile, data string) Produced {
	u := UnitInput{ID: "user", Kind: "user", OS: "linux", Mode: "local", Environment: "workstation"}
	ids := mcpid.Context{Home: "/home/alice"}
	if isRepoScope(f.scope) {
		u.ID, u.Kind, ids.Workspace = acmeRepo, "repository", "/work/acme"
	}
	return ModelMCPServers(context.Background(), u, FileInput{
		Path: f.path, Client: f.client, Scope: f.scope, Format: f.format, Size: int64(len(data)), Data: []byte(data),
	}, ids)
}

func projectMCP() mcpClientFile {
	return mcpClientFile{path: ".mcp.json", client: "claude-code", format: "json", scope: model.ScopeProject}
}

// oneServer returns the only node of a project .mcp.json with the server
// name and the entry body.
func oneServer(t *testing.T, f mcpClientFile, name, entry string) model.Node {
	t.Helper()
	p := produceServers(f, `{"mcpServers": {"`+name+`": `+entry+`}}`)
	if len(p.Nodes) != 1 {
		t.Fatalf("nodes %d, diagnostics %v", len(p.Nodes), p.Diagnostics)
	}
	return p.Nodes[0]
}

func strAt(t *testing.T, n model.Node, ptr string) string {
	t.Helper()
	s, ok := resolveOne(t, n, ptr).Str()
	if !ok {
		t.Fatalf("%s is not a string", ptr)
	}
	return s
}

// TestEntrySHA256SecretRotation: rotating the token in env or in the
// arguments changes neither entry_sha256 nor launch_id (criterion 1). The
// token is a detected secret, a plain value after a credential flag, or a
// positional secret.
func TestEntrySHA256SecretRotation(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, entry string }{
		{"env", `{"command": "npx", "args": ["-y", "@acme/mcp-files@1.4.2"], "env": {"GITHUB_TOKEN": "@SECRET@"}}`},
		{"flag argument", `{"command": "npx", "args": ["-y", "@acme/mcp-files@1.4.2", "--api-key", "@SECRET@"]}`},
		{"key=value argument", `{"command": "acme-mcp", "args": ["--api-key=@SECRET@"]}`},
		{"positional argument", `{"command": "acme-mcp", "args": ["serve", "@SECRET@"]}`},
		{"header", `{"url": "https://mcp.example.com/mcp", "headers": {"Authorization": "Bearer @SECRET@"}}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			tokens := []string{syntheticSecret, rotatedSecret}
			if c.name != "positional argument" { // a positional token is redacted only when it has a secret's shape
				tokens = append(tokens, "acme-plain-1", "acme-plain-2")
			}
			var hashes, ids []string
			for _, tok := range tokens {
				n := oneServer(t, projectMCP(), "files", strings.ReplaceAll(c.entry, "@SECRET@", tok))
				hashes, ids = append(hashes, strAt(t, n, "/entry_sha256")), append(ids, strAt(t, n, "/launch_id"))
			}
			if !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(hashes[0]) {
				t.Fatalf("entry_sha256 = %q, want sha256: and 64 hexadecimal characters", hashes[0])
			}
			for i := range tokens {
				if hashes[i] != hashes[0] || ids[i] != ids[0] {
					t.Errorf("token %d: entry_sha256 %s launch_id %s, want %s and %s", i, hashes[i], ids[i], hashes[0], ids[0])
				}
			}
		})
	}
}

// TestEntrySHA256RotationDialects: rotating a token in a URL query, in a
// Codex TOML entry or in ~/.claude.json (top level and per project) leaves
// every entry_sha256 and launch_id unchanged. A server URL loses its
// userinfo in the canonical object, so a password there is never hashed.
func TestEntrySHA256RotationDialects(t *testing.T) {
	t.Parallel()
	codex := mcpClientFile{path: "~/.codex/config.toml", client: "codex", format: "toml", scope: model.ScopeUser}
	claude := mcpClientFile{path: "~/.claude.json", client: "claude-code", format: "json", scope: model.ScopeUser}
	for _, c := range []struct {
		name, data string
		f          mcpClientFile
		nodes      int
	}{
		{"URL query", `{"mcpServers": {"s": {"url": "https://mcp.example.com/mcp?token=@SECRET@"}}}`, projectMCP(), 1},
		{"URL userinfo", `{"mcpServers": {"s": {"url": "https://alice:@SECRET@@mcp.example.com/mcp"}}}`, projectMCP(), 1},
		{"codex", `[mcp_servers.a]
command = "npx"
args = ["-y", "@acme/mcp-files@1.4.2", "--api-key", "@SECRET@"]
env = { GITHUB_TOKEN = "@SECRET@" }
env_vars = ["LOCAL_TOKEN"]

[mcp_servers.b]
url = "https://mcp.example.com/tracker"
bearer_token_env_var = "TRACKER_TOKEN"
http_headers = { "X-Api-Key" = "@SECRET@" }
`, codex, 2},
		{"claude.json", `{"mcpServers": {"a": {"command": "acme-mcp", "args": ["--api-key=@SECRET@"], "env": {"K": "@SECRET@"}}},
"projects": {"/work/acme": {"mcpServers": {"b": {"url": "https://mcp.example.com/mcp", "headers": {"Authorization": "Bearer @SECRET@"}}}}}}`, claude, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var first []string
			for i, tok := range []string{syntheticSecret, rotatedSecret, "acme-plain-1", "acme-plain-2"} {
				p := produceServers(c.f, strings.ReplaceAll(c.data, "@SECRET@", tok))
				if len(p.Nodes) != c.nodes {
					t.Fatalf("token %d: %d nodes, want %d, diagnostics %v", i, len(p.Nodes), c.nodes, p.Diagnostics)
				}
				var got []string
				for _, n := range p.Nodes {
					got = append(got, strAt(t, n, "/entry_sha256"), strAt(t, n, "/launch_id"))
				}
				if i == 0 {
					first = got
				} else if !reflect.DeepEqual(got, first) {
					t.Errorf("token %d: identities %v, want %v", i, got, first)
				}
			}
		})
	}
}

// TestMCPServersLaunchAlignment: in files with several groups (Codex
// plugins, ~/.claude.json projects) every node gets the launch of its own
// entry, and a launch whose id is not the node's gives no identity.
func TestMCPServersLaunchAlignment(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		f    mcpClientFile
		data string
	}{
		{mcpClientFile{path: "~/.codex/config.toml", client: "codex", format: "toml", scope: model.ScopeUser}, `[mcp_servers.a]
command = "cmd-a"

[plugins.acme.mcp_servers.b]
command = "cmd-b"

[mcp_servers.c]
command = "cmd-c"
`},
		{
			mcpClientFile{path: "~/.claude.json", client: "claude-code", format: "json", scope: model.ScopeUser},
			`{"mcpServers": {"a": {"command": "cmd-a"}}, "projects": {"/work/acme": {"mcpServers": {"b": {"command": "cmd-b"}}}, "/work/other": {"mcpServers": {"c": {"command": "cmd-c"}}}}}`,
		},
	} {
		p := produceServers(c.f, c.data)
		if len(p.Nodes) != 3 {
			t.Fatalf("%s: %d nodes, want 3, diagnostics %v", c.f.path, len(p.Nodes), p.Diagnostics)
		}
		for _, n := range p.Nodes {
			name := strAt(t, n, "/name")
			if got := strAt(t, n, "/launch_canonical/cmd"); got != "cmd-"+name {
				t.Errorf("%s: server %s has the launch of %s", c.f.path, name, got)
			}
		}
	}
	a := oneServer(t, projectMCP(), "a", `{"command": "cmd-a"}`)
	other := entryLaunch(mustNode(t, `{"command": "cmd-b"}`), dialectOf(ClientClaudeCode), mcpid.Context{})
	if other == nil {
		t.Fatal("no launch for cmd-b")
	}
	n := a
	n.Fields = withIdentity(a, mcpLaunch{Launch: other})
	for _, key := range append(identityFields(), "launch_id", "package") {
		if !field(t, n, key).IsUnknown() {
			t.Errorf("misaligned launch: %s = %v, want unknown", key, field(t, n, key))
		}
	}
}

// mustNode parses a JSON object into a positioned tree.
func mustNode(t *testing.T, s string) *Node {
	t.Helper()
	root, diags := mcpRoot(context.Background(), Input{Unit: "u", Path: "x.json", Data: []byte(s)}, "json", false)
	if root == nil {
		t.Fatalf("parse %s: %v", s, diags)
	}
	return root
}

// TestEntrySHA256Rename: renaming the server changes entry_sha256 and
// leaves launch_id (criterion 1); changing the launch changes both.
func TestEntrySHA256Rename(t *testing.T) {
	t.Parallel()
	const entry = `{"command": "npx", "args": ["-y", "@acme/mcp-files@1.4.2"]}`
	a, b := oneServer(t, projectMCP(), "files", entry), oneServer(t, projectMCP(), "files2", entry)
	if strAt(t, a, "/launch_id") != strAt(t, b, "/launch_id") {
		t.Errorf("launch_id changed with the name")
	}
	if strAt(t, a, "/entry_sha256") == strAt(t, b, "/entry_sha256") {
		t.Errorf("entry_sha256 did not change with the name")
	}
	c := oneServer(t, projectMCP(), "files", `{"command": "npx", "args": ["-y", "@acme/mcp-files@1.4.3"]}`)
	if strAt(t, a, "/launch_id") == strAt(t, c, "/launch_id") || strAt(t, a, "/entry_sha256") == strAt(t, c, "/entry_sha256") {
		t.Errorf("launch_id or entry_sha256 did not change with the package version")
	}
}

// TestEntrySHA256Definition: entry_sha256 is SHA-256 over the JCS of
// {"name", "launch": the launch_id canonical object} (scan-engine §8.1),
// here written out for one entry.
func TestEntrySHA256Definition(t *testing.T) {
	t.Parallel()
	n := oneServer(t, projectMCP(), "files", `{"command": "npx", "args": ["-y", "@acme/mcp-files@1.4.2", "--api-key", "acme-plain-1"], "env": {"GITHUB_TOKEN": "x"}}`)
	const jcs = `{"launch":{"args":["--api-key","<redacted>"],"cmd":"npx","env_keys":["GITHUB_TOKEN"],"pkg":"npm:@acme/mcp-files@1.4.2","t":"stdio"},"name":"files"}`
	sum := sha256.Sum256([]byte(jcs))
	if got, want := strAt(t, n, "/entry_sha256"), "sha256:"+hex.EncodeToString(sum[:]); got != want {
		t.Errorf("entry_sha256 = %s, want %s", got, want)
	}
	if got := strAt(t, n, "/launch_canonical/cmd"); got != "npx" {
		t.Errorf("launch_canonical/cmd = %q, want npx", got)
	}
}

// TestMCPServersPackage: package is {manager, name, version, pinned,
// coordinate} for every coordinate form of pkg/mcpid, and null without one.
func TestMCPServersPackage(t *testing.T) {
	t.Parallel()
	const commit = "0123456789012345678901234567890123456789"
	for _, c := range []struct{ name, entry, want string }{
		{"npm scoped pinned", `{"command": "npx", "args": ["-y", "@acme/mcp-files@1.4.2"]}`, `{"coordinate":"npm:@acme/mcp-files@1.4.2","manager":"npm","name":"@acme/mcp-files","pinned":true,"version":"1.4.2"}`},
		{"npm exec unpinned", `{"command": "npm", "args": ["exec", "--", "mcp-server"]}`, `{"coordinate":"npm:mcp-server","manager":"npm","name":"mcp-server","pinned":false,"version":null}`},
		{"npm git", `{"command": "npx", "args": ["github:acme/x#` + commit + `"]}`, `{"coordinate":"npm-git:github:acme/x#` + commit + `","manager":"git","name":"github:acme/x","pinned":true,"version":"` + commit + `"}`},
		{"npm file", `{"command": "npx", "args": ["./local-pkg"]}`, `{"coordinate":"npm-file:./local-pkg","manager":"file","name":"./local-pkg","pinned":null,"version":null}`},
		{"npm URL", `{"command":"npx","args":["https://example.com/x.tgz"]}`, `{"coordinate":"npm-url:https://example.com/x.tgz","manager":"url","name":"https://example.com/x.tgz","pinned":false,"version":null}`},
		{"npm URL query", `{"command":"npx","args":["https://example.com/x.tgz?version=1"]}`, `{"coordinate":"npm-url:https://example.com/x.tgz?version=1","manager":"url","name":"https://example.com/x.tgz?version=1","pinned":false,"version":null}`},
		{"pypi", `{"command": "uvx", "args": ["--from", "acme-tool==1.0", "acme-tool"]}`, `{"coordinate":"pypi:acme-tool@1.0","manager":"pypi","name":"acme-tool","pinned":true,"version":"1.0"}`},
		{"pypi extras", `{"command": "uvx", "args": ["--from", "Acme_Tool[cli,b]==1.0", "acme-tool"]}`, `{"coordinate":"pypi:acme-tool[b,cli]@1.0","manager":"pypi","name":"acme-tool","pinned":true,"version":"1.0"}`},
		{"pypi extras range", `{"command": "uvx", "args": ["--from", "acme-tool[cli]>=1,<2", "acme-tool"]}`, `{"coordinate":"pypi:acme-tool[cli]@>=1,<2","manager":"pypi","name":"acme-tool","pinned":false,"version":">=1,<2"}`},
		{"pypi extras unpinned", `{"command": "uvx", "args": ["acme-tool[cli]"]}`, `{"coordinate":"pypi:acme-tool[cli]","manager":"pypi","name":"acme-tool","pinned":false,"version":null}`},
		{"pypi path extras", `{"command": "uvx", "args": ["./tools/srv[cli]"]}`, `{"coordinate":"pypi:./tools/srv[cli]","manager":"pypi","name":"./tools/srv[cli]","pinned":false,"version":null}`},
		{"pypi git commit", `{"command": "uvx", "args": ["--from", "git+https://example.com/acme/x@` + commit + `", "x"]}`, `{"coordinate":"pypi-git:git+https://example.com/acme/x@` + commit + `","manager":"git","name":"git+https://example.com/acme/x","pinned":true,"version":"` + commit + `"}`},
		{"pypi git branch", `{"command": "uvx", "args": ["--from", "git+https://example.com/acme/x@main", "x"]}`, `{"coordinate":"pypi-git:git+https://example.com/acme/x@main","manager":"git","name":"git+https://example.com/acme/x","pinned":false,"version":"main"}`},
		{"pypi git no revision", `{"command": "uvx", "args": ["--from", "git+https://example.com/acme/x", "x"]}`, `{"coordinate":"pypi-git:git+https://example.com/acme/x","manager":"git","name":"git+https://example.com/acme/x","pinned":false,"version":null}`},
		{"pypi git subdirectory", `{"command": "uvx", "args": ["--from", "git+https://example.com/acme/x@v1#subdirectory=a/b", "x"]}`, `{"coordinate":"pypi-git:git+https://example.com/acme/x@v1#subdirectory=a/b","manager":"git","name":"git+https://example.com/acme/x","pinned":false,"version":"v1"}`},
		{"nuget", `{"command": "dnx", "args": ["Acme.Tool@1.2.3"]}`, `{"coordinate":"nuget:acme.tool@1.2.3","manager":"nuget","name":"acme.tool","pinned":true,"version":"1.2.3"}`},
		{"oci tag", `{"command": "docker", "args": ["run", "-i", "--rm", "ghcr.io/acme/x:1"]}`, `{"coordinate":"oci:ghcr.io/acme/x:1","manager":"oci","name":"ghcr.io/acme/x","pinned":false,"version":"1"}`},
		{"oci registry port", `{"command": "docker", "args": ["run", "-i", "--rm", "localhost:5000/acme/x"]}`, `{"coordinate":"oci:localhost:5000/acme/x:latest","manager":"oci","name":"localhost:5000/acme/x","pinned":false,"version":"latest"}`},
		{"direct binary", `{"command": "acme-mcp"}`, `null`},
		{"remote", `{"url": "https://mcp.example.com/mcp"}`, `null`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, err := field(t, oneServer(t, projectMCP(), "s", c.entry), "package").MarshalJSON()
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != c.want {
				t.Errorf("package = %s\n       want %s", got, c.want)
			}
		})
	}
}

// TestPackageValueOCI: an OCI coordinate splits its tag only after the last
// "/", so a registry port is never a version, with or without a tag.
func TestPackageValueOCI(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ coord, name, version string }{
		{"oci:localhost:5000/acme/x", "localhost:5000/acme/x", "null"},
		{"oci:localhost:5000/acme/x:1", "localhost:5000/acme/x", `"1"`},
		{"oci:localhost:5000/acme/x@sha256:0a", "localhost:5000/acme/x", `"sha256:0a"`},
		{"oci:docker.io/library/x", "docker.io/library/x", "null"},
	} {
		v := packageValue(&mcpid.Launch{Package: c.coord})
		name, _ := v.Get("name")
		ver, _ := v.Get("version")
		got, err := ver.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		if s, _ := name.Str(); s != c.name || string(got) != c.version {
			t.Errorf("%s: name %q version %s, want %q and %s", c.coord, s, got, c.name, c.version)
		}
	}
}

// TestMCPServersRestrictionAgrees: the second parse of ModelMCPServers
// reads a file with the same privacy restriction as ModelMCPFile, so every
// entry with a launch keeps its identity, whatever the path form.
func TestMCPServersRestrictionAgrees(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(filepath.Join(mcpClientsDir, "claude-code", "dot-claude.json"))
	if err != nil {
		t.Fatal(err)
	}
	raw := string(expandSecretTemplates(t, b))
	for _, c := range []struct {
		path  string
		nodes int
	}{{"~/.claude.json", 2}, {`C:\Users\alice\.claude.json`, 2}, {"~/.claude.json.backup", 1}} {
		f := mcpClientFile{path: c.path, client: "claude-code", format: "json", scope: model.ScopeUser}
		p := produceServers(f, raw)
		if len(p.Nodes) != c.nodes {
			t.Fatalf("%s: %d nodes, want %d", c.path, len(p.Nodes), c.nodes)
		}
		for _, n := range p.Nodes {
			if field(t, n, "entry_sha256").IsUnknown() || field(t, n, "launch_canonical").IsUnknown() {
				t.Errorf("%s: an entry lost its identity in the second parse", c.path)
			}
		}
	}
}

// TestMCPServersRepoLocal: repo_local is true when a project-scope stdio
// entry starts code of the repository (scan-rules-catalogue SCN-505), and
// feed_matches is an empty list (there is no feed yet).
func TestMCPServersRepoLocal(t *testing.T) {
	t.Parallel()
	user := mcpClientFile{path: "~/.cursor/mcp.json", client: "cursor", format: "json", scope: model.ScopeUser}
	for _, c := range []struct {
		name  string
		f     mcpClientFile
		entry string
		want  bool
	}{
		{"workspace variable argument", projectMCP(), `{"command": "node", "args": ["${workspaceFolder}/tools/mcp/server.js"]}`, true},
		{"project directory variable", projectMCP(), `{"command": "${CLAUDE_PROJECT_DIR}/bin/server"}`, true},
		{"relative command", projectMCP(), `{"command": "./bin/server"}`, true},
		{"relative command without dot", projectMCP(), `{"command": "bin/server"}`, true},
		{"absolute path under the workspace", projectMCP(), `{"command": "/work/acme/bin/server"}`, true},
		{"relative argument", projectMCP(), `{"command": "python3", "args": ["../tools/server.py"]}`, true},
		{"bare script", projectMCP(), `{"command":"python3","args":["server.py"]}`, true},
		{"dist script", projectMCP(), `{"command":"node","args":["dist/index.js"]}`, true},
		{"nested script", projectMCP(), `{"command":"node","args":["tools/mcp/server.js"]}`, true},
		{"windows relative script", projectMCP(), `{"command":"node","args":["tools\\mcp\\server.js"]}`, true},
		{"workspace option", projectMCP(), `{"command":"node","args":["--root=${workspaceFolder}/x"]}`, true},
		{"relative option", projectMCP(), `{"command":"node","args":["--root=tools/mcp"]}`, true},
		{"workspace cwd", projectMCP(), `{"command":"node","cwd":"${workspaceFolder}"}`, true},
		{"relative cwd", projectMCP(), `{"command":"node","cwd":"tools"}`, true},
		{"dot cwd", projectMCP(), `{"command":"node","cwd":"."}`, true},
		{"relative file package", projectMCP(), `{"command":"npx","args":["file:tools/mcp"]}`, true},
		{"absolute cwd", projectMCP(), `{"command":"node","cwd":"/srv/tools"}`, false},
		{"home cwd", projectMCP(), `{"command":"node","cwd":"${HOME}/tools"}`, false},
		{"absolute option", projectMCP(), `{"command":"node","args":["--root=/srv/tools"]}`, false},
		{"windows absolute argument", projectMCP(), `{"command":"node","args":["C:\\tools\\server.js"]}`, false},
		{"URL argument", projectMCP(), `{"command":"node","args":["https://example.com/server.js"]}`, false},
		{"reference argument", projectMCP(), `{"command":"node","args":["${SERVER_PATH}"]}`, false},
		{"ordinary option", projectMCP(), `{"command":"node","args":["serve","--verbose"]}`, false},
		{"local package", projectMCP(), `{"command": "npx", "args": ["./local-pkg"]}`, true},
		{"workspace file package", projectMCP(), `{"command":"npx","args":["file:/work/acme/pkg"]}`, true},
		{"workspace file URL package", projectMCP(), `{"command":"npx","args":["file:///work/acme/pkg"]}`, true},
		{"workspace path package", projectMCP(), `{"command":"npx","args":["/work/acme/pkg"]}`, true},
		{"path package outside", projectMCP(), `{"command":"npx","args":["/work/acme-other/pkg"]}`, false},
		{"path package leaving the workspace", projectMCP(), `{"command":"npx","args":["/work/acme/../other/pkg"]}`, false},
		{"file URL package outside", projectMCP(), `{"command":"npx","args":["file:///srv/pkg"]}`, false},
		{"npm GitHub shorthand", projectMCP(), `{"command":"npx","args":["tools/mcp"]}`, false},
		{"relative python package", projectMCP(), `{"command":"uvx","args":["--from","./tools/srv","srv"]}`, true},
		{"workspace python package", projectMCP(), `{"command":"uvx","args":["${workspaceFolder}/srv"]}`, true},
		{"relative pipx package", projectMCP(), `{"command":"pipx","args":["run","--spec","../srv","srv"]}`, true},
		{"python file package", projectMCP(), `{"command":"uvx","args":["--from","file:tools/srv","srv"]}`, true},
		{"python direct reference", projectMCP(), `{"command":"uvx","args":["--from","srv @ file:///work/acme/srv","srv"]}`, true},
		{"python git repository", projectMCP(), `{"command":"uvx","args":["--from","git+file:///work/acme","srv"]}`, true},
		{"python direct reference outside", projectMCP(), `{"command":"uvx","args":["--from","srv @ file:///srv/x","srv"]}`, false},
		{"python direct reference URL", projectMCP(), `{"command":"uvx","args":["--from","srv @ https://example.com/srv.whl","srv"]}`, false},
		{"python git remote", projectMCP(), `{"command":"uvx","args":["--from","git+https://example.com/acme/srv","srv"]}`, false},
		{"python package", projectMCP(), `{"command":"uvx","args":["--from","acme-tool==1.0","acme-tool"]}`, false},
		{"workspace file URL argument", projectMCP(), `{"command":"node","args":["file:///work/acme/x.js"]}`, true},
		{"workspace variable file URL", projectMCP(), `{"command":"node","args":["file://${workspaceFolder}/x.js"]}`, true},
		{"file URL argument outside", projectMCP(), `{"command":"node","args":["file:///srv/x.js"]}`, false},
		{"file URL of another host", projectMCP(), `{"command":"node","args":["file://server/x.js"]}`, false},
		{"absolute workspace option", projectMCP(), `{"command":"node","args":["--import=/work/acme/x.js"]}`, true},
		{"package", projectMCP(), `{"command": "npx", "args": ["-y", "@acme/mcp-files@1.4.2"]}`, false},
		{"system binary", projectMCP(), `{"command": "/usr/local/bin/acme-mcp", "args": ["--root", "/srv/data"]}`, false},
		{"home binary", projectMCP(), `{"command": "~/tools/acme-mcp"}`, false},
		{"remote", projectMCP(), `{"url": "https://mcp.example.com/mcp"}`, false},
		{"user scope", user, `{"command": "./bin/server"}`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			n := oneServer(t, c.f, "s", c.entry)
			if got, ok := field(t, n, "repo_local").Bool(); !ok || got != c.want {
				t.Errorf("repo_local = %v (boolean %v), want %v", got, ok, c.want)
			}
			if fm := field(t, n, "feed_matches"); fm.Kind() != model.KindList || fm.Len() != 0 {
				t.Errorf("feed_matches = %v, want an empty list", fm)
			}
		})
	}
}

// TestMCPServersRepoLocalRoots: a path below the workspace is recognised
// when the entry names it through the home directory or with a Windows drive,
// and an unknown workspace matches nothing.
func TestMCPServersRepoLocalRoots(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, entry string
		ids         mcpid.Context
		want        bool
	}{
		{"home path", `{"command":"node","args":["~/src/acme/x.js"]}`, mcpid.Context{Home: "/home/alice", Workspace: "/home/alice/src/acme"}, true},
		{"home command", `{"command":"${HOME}/src/acme/bin/srv"}`, mcpid.Context{Home: "/home/alice/", Workspace: "/home/alice/src/acme/"}, true},
		{"home path outside", `{"command":"node","args":["~/src/other/x.js"]}`, mcpid.Context{Home: "/home/alice", Workspace: "/home/alice/src/acme"}, false},
		{"windows file URL", `{"command":"node","args":["file:///c:/work/acme/x.js"]}`, mcpid.Context{Workspace: `C:\work\acme`}, true},
		{"windows option", `{"command":"node","args":["--import=C:\\work\\acme\\x.js"]}`, mcpid.Context{Workspace: `C:\work\acme`}, true},
		{"windows path outside", `{"command":"node","args":["file:///c:/work/acme2/x.js"]}`, mcpid.Context{Workspace: `C:\work\acme`}, false},
		{"no workspace", `{"command":"node","args":["--import=/work/acme/x.js"]}`, mcpid.Context{}, false},
		{"root workspace", `{"command":"node","args":["--import=/work/acme/x.js"]}`, mcpid.Context{Workspace: "/"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			data := `{"mcpServers": {"s": ` + c.entry + `}}`
			p := ModelMCPServers(t.Context(), UnitInput{ID: acmeRepo, Kind: "repository"}, FileInput{
				Path: ".mcp.json", Client: "claude-code", Scope: model.ScopeProject, Format: "json", Size: int64(len(data)), Data: []byte(data),
			}, c.ids)
			if len(p.Nodes) != 1 {
				t.Fatalf("%d nodes, diagnostics %v", len(p.Nodes), p.Diagnostics)
			}
			if got, ok := field(t, p.Nodes[0], "repo_local").Bool(); !ok || got != c.want {
				t.Errorf("repo_local = %v (boolean %v), want %v", got, ok, c.want)
			}
		})
	}
}

// TestMCPServersProperties: over generated entries, the identity fields are
// all known or all Unknown together with launch_id; a package keeps its
// coordinate, of which name and version are parts; the same entry in user
// scope is never repository-local; and no known identity field holds a
// secret. The generator is seeded, so a failure repeats.
func TestMCPServersProperties(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(43, 1)) //nolint:gosec // G404: deterministic test input, not a secret
	commands := []string{"npx", "npm", "uvx", "pipx", "dnx", "docker", "node", "./bin/srv", `tools\srv.exe`, "/usr/bin/node", "", "~/x"}
	tokens := []string{
		"-y", "--", "exec", "run", "--from", "--spec", "-p", "-c", "--root=", "--token", "@", "@acme/x", "@acme/x@1.2.3", "x@", ":", "#",
		"./pkg", "../pkg", "file:", "file:pkg", "file://", "file:///work/acme/x", "/work/acme/x", "/", ".", "", "srv @ ./srv", "acme==1.0", "acme[b,a]>=1",
		"github:acme/x#main", "git+https://example.com/x@v1", "git+file:///work/acme", "ghcr.io/acme/x:1", "localhost:5000/x", "x@sha256:0a",
		"https://example.com/x.tgz?sig=acme", "https://alice:pass@example.com/x", "${workspaceFolder}", "${HOME}/x", "${X}", "C:\\x", "\u00e9/x",
		syntheticSecret, "--api-key=" + syntheticSecret, "https://example.com/" + syntheticSecret,
	}
	user := mcpClientFile{path: "~/.cursor/mcp.json", client: "cursor", format: "json", scope: model.ScopeUser}
	known, packages, local := 0, 0, 0
	for range 400 {
		args := make([]string, rng.IntN(5))
		for i := range args {
			args[i] = tokens[rng.IntN(len(tokens))]
		}
		b, err := json.Marshal(map[string]any{"command": commands[rng.IntN(len(commands))], "args": args})
		if err != nil {
			t.Fatal(err)
		}
		n := oneServer(t, projectMCP(), "s", string(b))
		unknown := field(t, n, "launch_id").IsUnknown()
		for _, key := range append(identityFields(), "package") {
			v := field(t, n, key)
			if v.IsUnknown() != unknown {
				t.Fatalf("%s: %s unknown %v, launch_id unknown %v", b, key, v.IsUnknown(), unknown)
			}
			if out, err := v.MarshalJSON(); err != nil || strings.Contains(string(out), syntheticSecret) {
				t.Fatalf("%s: %s holds a secret or does not render (%v)", b, key, err)
			}
		}
		if unknown {
			continue
		}
		known++
		if is, _ := field(t, n, "repo_local").Bool(); is {
			local++
		}
		if is, ok := field(t, oneServer(t, user, "s", string(b)), "repo_local").Bool(); !ok || is {
			t.Fatalf("%s: repo_local in user scope = %v (boolean %v)", b, is, ok)
		}
		pkg := field(t, n, "package")
		if pkg.Kind() == model.KindNull {
			continue
		}
		packages++
		coord := strAt(t, n, "/package/coordinate")
		version, _ := pkg.Get("version")
		ver, _ := version.Str()
		if name := strAt(t, n, "/package/name"); !strings.Contains(coord, name) || !strings.HasSuffix(coord, ver) {
			t.Fatalf("%s: name %q and version %q are not parts of %q", b, name, ver, coord)
		}
	}
	if known < 100 || packages < 50 || local < 25 {
		t.Errorf("%d known, %d packages, %d repository-local: the generator proves too little", known, packages, local)
	}
}

func TestEntryHashRejectsUnsafeCanonical(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, key string
		value     any
	}{
		{"package password", "pkg", "npm-url:https://alice:{{secret:password:1}}@example.com/x.tgz"},
		{"package userinfo", "pkg", "npm-url:https://{{secret:password:1}}@example.com/x.tgz"},
		{"package query signature", "pkg", "npm-url:https://example.com/x.tgz?sig=acme"},
		{"package encoded query key", "pkg", "npm-url:https://example.com/x.tgz?%74oken=acme"},
		{"package credential suffix", "pkg", "npm-url:https://example.com/x.tgz?CUSTOM-API-KEY=acme"},
		{"package encoded query value", "pkg", "npm-url:https://example.com/x.tgz?value=" + strings.Replace(syntheticSecret, "gh", "%67%68", 1)},
		{"package malformed query", "pkg", "npm-url:https://example.com/x.tgz?%ZZ=acme"},
		{"redacted password with userinfo", "pkg", "npm-url:https://alice:<redacted>@example.com/x.tgz"},
		{"git userinfo", "pkg", "pypi-git:git+https://alice:{{secret:password:1}}@example.com/x"},
		{"package token", "pkg", "npm:acme@" + syntheticSecret},
		{"command token", "cmd", syntheticSecret},
		{"cwd token", "cwd", "/work/" + syntheticSecret},
		{"URL token", "url", "https://example.com/" + syntheticSecret},
		{"argument token", "args", []any{syntheticSecret}},
		{"launcher URL", "launcher_args", []any{"--registry=https://alice:{{secret:password:1}}@example.com"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, err := json.Marshal(map[string]any{"t": "stdio", c.key: c.value})
			if err != nil {
				t.Fatal(err)
			}
			if obj, hash, ok := entryHash(model.NewString("s", "name", model.Loc{}), b); ok || hash != "" || obj != nil {
				t.Error("unsafe canonical object produced an entry hash")
			}
		})
	}
}

func TestMCPServersUnsafeIdentityUnknown(t *testing.T) {
	t.Parallel()
	for _, spec := range []string{
		"https://alice:{{secret:password:1}}@example.com/x.tgz",
		"https://{{secret:password:1}}@example.com/x.tgz",
		"https://example.com/x.tgz?sig=acme",
		"https://example.com/x.tgz?%74oken=acme",
		"https://example.com/" + syntheticSecret + ".tgz",
	} {
		entry, err := json.Marshal(map[string]any{"command": "npx", "args": []string{spec}})
		if err != nil {
			t.Fatal(err)
		}
		n := oneServer(t, projectMCP(), "s", string(entry))
		for _, key := range append(identityFields(), "package", "launch_id", "pinned") {
			if !field(t, n, key).IsUnknown() {
				t.Errorf("unsafe launch: %s must be unknown", key)
			}
		}
	}
}

func TestMCPServersLocalScope(t *testing.T) {
	t.Parallel()
	f := mcpClientFile{path: "~/.claude.json", client: "claude-code", format: "json", scope: model.ScopeUser}
	p := produceServers(f, `{"projects":{"/work/acme":{"mcpServers":{"s":{"command":"node","args":["/work/acme/dist/index.js"]}}}}}`)
	if len(p.Nodes) != 1 {
		t.Fatalf("got %d nodes, want 1", len(p.Nodes))
	}
	n := p.Nodes[0]
	if got, ok := field(t, n, "repo_local").Bool(); !ok || !got || n.Scope != model.ScopeLocal {
		t.Error("per-project local entry must be repository-local")
	}
}

// TestMCPServersFailClosed: an entry without a launch identity has Unknown
// identity fields, never absent or empty ones; a file that does not parse
// yields what ModelMCPFile yields.
func TestMCPServersFailClosed(t *testing.T) {
	t.Parallel()
	n := oneServer(t, projectMCP(), "s", `{"command": "npx", "args": "not-a-list"}`)
	for _, key := range append(identityFields(), "launch_id", "package") {
		if !field(t, n, key).IsUnknown() {
			t.Errorf("%s = %v, want unknown", key, field(t, n, key))
		}
	}
	p := produceServers(projectMCP(), `{"mcpServers": {"s": {"command": "npx"`)
	if len(p.Nodes) != 0 || len(p.Unparsed) != 1 || len(p.Diagnostics) != 1 {
		t.Errorf("unparsable file: nodes %d, unparsed %v, diagnostics %v", len(p.Nodes), p.Unparsed, p.Diagnostics)
	}
}

// TestMCPServersFixtures: over every client fixture, a node of
// ModelMCPServers is the node of ModelMCPFile plus the identity fields (and
// its package); every node with a launch_id has an entry_sha256; the
// rendered model holds no secret and no value the privacy reader drops.
func TestMCPServersFixtures(t *testing.T) {
	t.Parallel()
	sha := regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	strip := func(t *testing.T, n model.Node, keys ...string) map[string]any {
		t.Helper()
		b, err := n.Root().MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		for _, leak := range []string{syntheticSecret, "acme-plain-value", "fixture prompt text", "alice@example.com", "not-kept"} {
			if strings.Contains(string(b), leak) {
				t.Errorf("rendered node contains %q", leak)
			}
		}
		for _, k := range keys {
			delete(m, k)
		}
		return m
	}
	nodes := 0
	for _, c := range mcpClientCases() {
		for _, f := range c.files {
			b, err := os.ReadFile(filepath.Join(mcpClientsDir, c.name, f.src))
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			raw := string(expandSecretTemplates(t, b))
			base, got := produceMCPFile(f, []byte(raw)), produceServers(f, raw)
			if len(got.Nodes) != len(base.Nodes) || len(got.Nodes) == 0 || !reflect.DeepEqual(got.Diagnostics, base.Diagnostics) {
				t.Fatalf("%s/%s: %d nodes, want the %d of ModelMCPFile and its diagnostics", c.name, f.src, len(got.Nodes), len(base.Nodes))
			}
			for i, n := range got.Nodes {
				nodes++
				keys := append(identityFields(), "package", "host_class", "auth_header_present", "auto_yes", "image_ref")
				if !reflect.DeepEqual(strip(t, n, keys...), strip(t, base.Nodes[i], keys...)) {
					t.Errorf("%s/%s node %d: a field of ModelMCPFile changed", c.name, f.src, i)
				}
				if id, ok := field(t, n, "launch_id").Str(); ok && id != "" {
					if h, _ := field(t, n, "entry_sha256").Str(); !sha.MatchString(h) {
						t.Errorf("%s/%s node %d: entry_sha256 = %q", c.name, f.src, i, h)
					}
				}
			}
		}
	}
	if nodes != 25 {
		t.Errorf("%d fixture nodes, want 25", nodes)
	}
}

func TestMCPHostEvidence(t *testing.T) {
	for _, c := range []struct{ name, entry, class, auth string }{
		{"loopback", `{"url":"http://localhost"}`, `"loopback"`, `false`},
		{"private", `{"url":"http://10.0.0.5","headers":{"authorization":"example"}}`, `"private"`, `true`},
		{"capitalised header", `{"url":"http://10.0.0.5","headers":{"Authorization":"example"}}`, `"private"`, `true`},
		{"upper-case header", `{"url":"http://10.0.0.5","headers":{"AUTHORIZATION":"example"}}`, `"private"`, `true`},
		{"other header", `{"url":"http://10.0.0.5","headers":{"X-Api-Version":"1"}}`, `"private"`, `false`},
		{"single", `{"url":"http://server"}`, `"single_label"`, `false`},
		{"public", `{"url":"http://mcp.example.com"}`, `"public"`, `false`},
		{"malformed", `{"url":"http://exa mple.com"}`, `null`, `false`},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := oneServer(t, projectMCP(), "s", c.entry)
			for key, want := range map[string]string{"host_class": c.class, "auth_header_present": c.auth} {
				got, err := field(t, n, key).MarshalJSON()
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != want {
					t.Errorf("%s = %s, want %s", key, got, want)
				}
			}
		})
	}
}

// TestMCPHostEvidenceCodex: a Codex entry has an authorisation header when
// bearer_token_env_var is set or env_http_headers names Authorization in any
// case; the variable names and values are never the evidence.
func TestMCPHostEvidenceCodex(t *testing.T) {
	codex := mcpClientFile{path: "~/.codex/config.toml", client: "codex", format: "toml", scope: model.ScopeUser}
	for _, c := range []struct{ name, extra, want string }{
		{"bearer", `bearer_token_env_var = "ACME_TOKEN"`, `true`},
		{"env header", "[mcp_servers.s.env_http_headers]\nAuthorization = \"ACME_TOKEN\"", `true`},
		{"env header lower", "[mcp_servers.s.env_http_headers]\nauthorization = \"ACME_TOKEN\"", `true`},
		{"static header", "[mcp_servers.s.http_headers]\nAuthorization = \"example\"", `true`},
		{"other header", "[mcp_servers.s.env_http_headers]\nX-Api-Version = \"ACME_VERSION\"", `false`},
		{"none", ``, `false`},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := produceServers(codex, "[mcp_servers.s]\nurl = \"http://mcp.example.com/mcp\"\n"+c.extra+"\n")
			if len(p.Nodes) != 1 {
				t.Fatalf("nodes %d, diagnostics %v", len(p.Nodes), p.Diagnostics)
			}
			got, err := field(t, p.Nodes[0], "auth_header_present").MarshalJSON()
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != c.want {
				t.Errorf("auth_header_present = %s, want %s", got, c.want)
			}
		})
	}
}

// TestMCPRunnerEvidence: auto_yes is true only for -y or --yes among the
// runner's own options, before the package; an argument of the server is
// not one. image_ref is the image of a container runner and null for every
// other package. Unparsed arguments make both Unknown.
func TestMCPRunnerEvidence(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, entry, yes, image string }{
		{"npx -y", `{"command":"npx","args":["-y","pkg"]}`, `true`, `null`},
		{"npx --yes", `{"command":"npx","args":["--yes","pkg@latest"]}`, `true`, `null`},
		{"npx path", `{"command":"/usr/bin/npx","args":["--quiet","-y","pkg"]}`, `true`, `null`},
		{"npm exec --yes", `{"command":"npm","args":["exec","--yes","--","pkg"]}`, `true`, `null`},
		{"dnx -y", `{"command":"dnx","args":["-y","Acme.Tool"]}`, `true`, `null`},
		{"server -y", `{"command":"npx","args":["pkg","-y"]}`, `false`, `null`},
		{"server --yes after --", `{"command":"npx","args":["--","pkg","--yes"]}`, `false`, `null`},
		{"package option value", `{"command":"npx","args":["-p","pkg","bin","--yes"]}`, `false`, `null`},
		{"uvx", `{"command":"uvx","args":["pkg","-y"]}`, `false`, `null`},
		{"docker latest", `{"command":"docker","args":["run","-i","--rm","image:latest"]}`, `false`, `"docker.io/library/image:latest"`},
		{"docker digest", `{"command":"docker","args":["run","ghcr.io/acme/x@sha256:` + strings.Repeat("a", 64) + `"]}`, `false`, `"ghcr.io/acme/x@sha256:` + strings.Repeat("a", 64) + `"`},
		{"local", `{"command":"node","args":["./server.js"]}`, `false`, `null`},
		{"remote", `{"url":"https://mcp.example.com/mcp"}`, `false`, `null`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			n := oneServer(t, projectMCP(), "s", c.entry)
			for key, want := range map[string]string{"auto_yes": c.yes, "image_ref": c.image} {
				got, err := field(t, n, key).MarshalJSON()
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != want {
					t.Errorf("%s = %s, want %s", key, got, want)
				}
			}
		})
	}
	for _, entry := range []string{`{"command":"npx","args":["-y",1]}`, `{"command":"npx","args":"-y pkg"}`, `{"command":1,"args":["-y","pkg"]}`} {
		n := oneServer(t, projectMCP(), "s", entry)
		for _, key := range []string{"auto_yes", "image_ref"} {
			if !field(t, n, key).IsUnknown() {
				t.Errorf("%s: %s should be unknown", entry, key)
			}
		}
	}
}

func TestMCPHostEvidenceUnknown(t *testing.T) {
	for _, c := range []struct{ entry, field string }{
		{`{"url":"http://exa mple.com"}`, "host_class"},
		{`{"url":"http://mcp.example.com","headers":"invalid"}`, "auth_header_present"},
		{`{"url":"http://mcp.example.com","headersHelper":"helper"}`, "auth_header_present"},
	} {
		n := oneServer(t, projectMCP(), "s", c.entry)
		if !field(t, n, c.field).IsUnknown() {
			t.Errorf("%s: %s should be unknown", c.entry, c.field)
		}
	}
}
