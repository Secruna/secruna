// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpid

import (
	"errors"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/canon"
)

// TestNpxYesIsNeutral: -y is behaviour-neutral.
func TestNpxYesIsNeutral(t *testing.T) {
	t.Parallel()
	const want = "sl1:nk9e7vmncj3m210t8gzwj2pj7n"
	for _, args := range [][]string{{"-y", "@acme/docs-mcp@1.4.2"}, {"@acme/docs-mcp@1.4.2"}} {
		got, err := LaunchID(Entry{Command: "npx", Args: args}, Context{})
		if err != nil {
			t.Fatalf("%q: %v", args, err)
		}
		if got.ID != want {
			t.Errorf("%q: id %s, want %s", args, got.ID, want)
		}
		if got.Package != "npm:@acme/docs-mcp@1.4.2" || got.Pinned == nil || !*got.Pinned {
			t.Errorf("%q: package %q pinned %s", args, got.Package, pinnedString(got.Pinned))
		}
	}
}

// TestSecretArgRedacted: the canonical bytes of npx-secret-arg contain
// <redacted> and no 4-character window of either synthetic token.
func TestSecretArgRedacted(t *testing.T) {
	t.Parallel()
	v := vectorByID(t, "npx-secret-arg")
	e, c := v.entry()
	got, err := LaunchID(e, c)
	if err != nil {
		t.Fatalf("LaunchID: %v", err)
	}
	s := string(got.Canonical)
	if !strings.Contains(s, "<redacted>") {
		t.Fatalf("canonical has no <redacted>: %s", s)
	}
	for _, token := range []string{e.Args[3], strings.TrimPrefix(e.Args[4], "--token=")} {
		for i := 0; i+4 <= len(token); i++ {
			if w := token[i : i+4]; strings.Contains(s, w) {
				t.Errorf("canonical contains %q from a synthetic token", w)
			}
		}
	}
}

// TestCanonicalCases pins behaviour of the reference implementation that no vector covers;
// the expected bytes were computed with docs/examples/mcpid/mcpid_ref.py.
func TestCanonicalCases(t *testing.T) {
	t.Parallel()
	ctx := Context{Home: `C:\Profiles\dev`, Workspace: `C:\Profiles\dev\src\app`}
	for _, tc := range []struct {
		name string
		e    Entry
		want string
	}{
		{"userinfo and key=value", Entry{Command: "server", Args: []string{
			"postgres://app:pw@db.example.com/x", "DB_PASSWORD=hunter2", "--secret", "${SECRET}", "--client-secret", "abc",
			"$HOME/x", "%APPDATA%\\y", "~\\z",
		}}, `{"args":["postgres://app:<redacted>@db.example.com/x","DB_PASSWORD=<redacted>","--secret","${SECRET}","--client-secret","<redacted>","<home>/x","${APPDATA}\\y","<home>/z"],"cmd":"server","env_keys":[],"t":"stdio"}`},
		{
			"windows paths and cwd",
			Entry{Command: `C:\Profiles\dev\src\app\bin\Srv.EXE`, Args: []string{`c:\profiles\dev\.\a\..\b`}, Cwd: `C:\Profiles\dev\src\app`},
			`{"args":["c:/profiles/dev/b"],"cmd":"srv","cmd_dir":"<workspace>/bin","cwd":"<workspace>","env_keys":[],"t":"stdio"}`,
		},
		{
			"npx options",
			Entry{Command: "npm", Args: []string{"x", "--registry", "https://npm.example.com", "-p", "acme-mcp@v1.0.0-rc.1", "-p", "Extra@2", "acme-mcp", "--api-key=" + "sk" + "-0123456789" + "abcdefghijklmn"}},
			`{"args":["--api-key=<redacted>"],"cmd":"npx","env_keys":[],"launcher_args":["--registry=https://npm.example.com","--package=npm:extra@2"],"pkg":"npm:acme-mcp@1.0.0-rc.1","t":"stdio"}`,
		},
		{
			"npx git spec",
			Entry{Command: "npx", Args: []string{"github:acme/mcp#0123456789abcdef0123456789abcdef01234567"}},
			`{"args":[],"cmd":"npx","env_keys":[],"pkg":"npm-git:github:acme/mcp#0123456789abcdef0123456789abcdef01234567","t":"stdio"}`,
		},
		{
			"ws remote",
			Entry{Transport: "WebSocket", URL: " wss://h.example.com:0443/a%2fb%41?token=x&q=1&q=0&sig=1 ", HeaderKeys: []string{"X-A", "x-a"}},
			`{"header_keys":["x-a"],"t":"ws","url":"wss://h.example.com/a%2FbA?q=0&q=1"}`,
		},
	} {
		got, err := LaunchID(tc.e, ctx)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if string(got.Canonical) != tc.want {
			t.Errorf("%s\n got %s\nwant %s", tc.name, got.Canonical, tc.want)
		}
	}
}

// TestScopeWithoutName: a package spec that is a scope without a name has no unscoped name, so
// the bin is always kept and two bins never share an identity. No vector can cover it: for the
// first and the last spec mcpid_ref.py raises IndexError instead of giving an identity.
func TestScopeWithoutName(t *testing.T) {
	t.Parallel()
	for spec, pkg := range map[string]string{
		"@scope":       "npm:@scope",
		"@scope/":      "npm:@scope/",
		"@scope@1.0.0": "npm:@scope@1.0.0",
	} {
		for _, bin := range []string{"bin", "scope", "@scope"} {
			got, err := LaunchID(Entry{Command: "npx", Args: []string{"-p", spec, bin}}, Context{})
			if err != nil {
				t.Fatalf("-p %s %s: %v", spec, bin, err)
			}
			want := `{"args":[],"bin":"` + bin + `","cmd":"npx","env_keys":[],"pkg":"` + pkg + `","t":"stdio"}`
			if string(got.Canonical) != want {
				t.Errorf("-p %s %s\n got %s\nwant %s", spec, bin, got.Canonical, want)
			}
		}
	}
}

// TestMalformedBracketHost: an authority that opens "[" without closing it is kept
// as written and marked url_unparsed, so distinct URLs never share the empty host. Deliberate
// deviation from mcpid_ref.py, which collapses every such URL to "https:///mcp".
func TestMalformedBracketHost(t *testing.T) {
	t.Parallel()
	seen := map[string]string{}
	for _, url := range []string{"https://[evil/mcp", "https://[good/mcp", "https://[::1/mcp", "https://[::1:8080"} {
		got, err := LaunchID(Entry{Transport: "http", URL: url}, Context{})
		if err != nil {
			t.Fatalf("%s: %v", url, err)
		}
		want := `{"header_keys":[],"t":"http","url":"` + url + `","url_unparsed":true}`
		if string(got.Canonical) != want {
			t.Errorf("%s\n got %s\nwant %s", url, got.Canonical, want)
		}
		if other, dup := seen[got.ID]; dup {
			t.Errorf("%s and %s share the identity %s", url, other, got.ID)
		}
		seen[got.ID] = url
	}
}

// TestUnparsedURLRedacted: a URL kept unparsed loses its userinfo password and the
// values of credential query parameters, as a parsed one does. Deliberate deviation from
// mcpid_ref.py step 8, which keeps the step-2 string as it is.
func TestUnparsedURLRedacted(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ url, want string }{
		{"https://u:first-pw@host:${PORT}/?api_key=abc&q=1&sig=x#f", "https://u:<redacted>@host:${PORT}/?api_key=<redacted>&q=1&sig=<redacted>#f"},
		{"https://u:${PW}@${env:HOST}/mcp?token=${TOKEN}", "https://u:${PW}@${HOST}/mcp?token=${TOKEN}"},
		{"https://[good/mcp?access_token=abc", "https://[good/mcp?access_token=<redacted>"},
	} {
		got, err := LaunchID(Entry{Transport: "http", URL: tc.url}, Context{})
		if err != nil {
			t.Fatalf("%s: %v", tc.url, err)
		}
		want := `{"header_keys":[],"t":"http","url":"` + tc.want + `","url_unparsed":true}`
		if string(got.Canonical) != want {
			t.Errorf("%s\n got %s\nwant %s", tc.url, got.Canonical, want)
		}
	}
}

// TestUpperCaseBaseFollowsReference: as in mcpid_ref.py split_command, a base name
// is lower-cased only together with a Windows executable suffix, so "NPX" is a direct binary
// and "NPX.CMD" is the npx launcher; "Docker", "UVX" and "CMD" without a suffix are neither a
// launcher nor the Windows shim. Expected bytes and ids computed with the architecture reference.
func TestUpperCaseBaseFollowsReference(t *testing.T) {
	t.Parallel()
	pkg := []string{"@acme/docs-mcp@1.4.2"}
	for _, tc := range []struct {
		cmd      string
		args     []string
		want, id string
		launcher bool
	}{
		{"NPX", pkg, `{"args":["@acme/docs-mcp@1.4.2"],"cmd":"NPX","env_keys":[],"t":"stdio"}`, "", false},
		{"NPX.CMD", pkg, `{"args":[],"cmd":"npx","env_keys":[],"pkg":"npm:@acme/docs-mcp@1.4.2","t":"stdio"}`, "", true},
		{
			"NPX.EXE",
			[]string{"-y", pkg[0]},
			`{"args":[],"cmd":"npx","env_keys":[],"pkg":"npm:@acme/docs-mcp@1.4.2","t":"stdio"}`,
			"sl1:nk9e7vmncj3m210t8gzwj2pj7n", true,
		},
		{
			"Docker",
			[]string{"run", "-i", "mcp/postgres"},
			`{"args":["run","-i","mcp/postgres"],"cmd":"Docker","env_keys":[],"t":"stdio"}`, "sl1:b9w1572aeg0m2re0gcganz5663", false,
		},
		{
			"UVX",
			[]string{"mcp-server-fetch@2025.4.7"},
			`{"args":["mcp-server-fetch@2025.4.7"],"cmd":"UVX","env_keys":[],"t":"stdio"}`, "sl1:txwn8g9c715sbj6j62tr1vk5tz", false,
		},
		{
			"CMD",
			[]string{"/C", "npx", "-y", pkg[0]},
			`{"args":["/C","npx","-y","@acme/docs-mcp@1.4.2"],"cmd":"CMD","env_keys":[],"t":"stdio"}`, "sl1:914y4cwjvm6n3cgh7n7772fq1s", false,
		},
		{
			"cmd",
			[]string{"/C", "NPX", "-y", pkg[0]},
			`{"args":["-y","@acme/docs-mcp@1.4.2"],"cmd":"NPX","env_keys":[],"t":"stdio"}`, "sl1:sx1p0nknrbry4rf3rrvx4g1eh3", false,
		},
	} {
		got, err := LaunchID(Entry{Command: tc.cmd, Args: tc.args}, Context{})
		if err != nil {
			t.Fatalf("%s: %v", tc.cmd, err)
		}
		if string(got.Canonical) != tc.want {
			t.Errorf("%s\n got %s\nwant %s", tc.cmd, got.Canonical, tc.want)
		}
		if tc.id != "" && got.ID != tc.id {
			t.Errorf("%s: launch_id = %s, want %s", tc.cmd, got.ID, tc.id)
		}
		if (got.Pinned != nil) != tc.launcher {
			t.Errorf("%s: pinned = %s; a launcher has a pin state, a direct binary none", tc.cmd, pinnedString(got.Pinned))
		}
	}
}

// TestDotDotAfterRootToken: a ".." right after <workspace> or <home> is kept, so a
// path that leaves the root never shares the identity of a path inside it. Deliberate deviation
// from mcpid_ref.py, which drops the "..".
func TestDotDotAfterRootToken(t *testing.T) {
	t.Parallel()
	ctx := Context{Home: "/home/alice", Workspace: "/home/alice/src/app"}
	inside, err := LaunchID(Entry{Command: "node", Args: []string{"${workspaceFolder}/tools/mcp/server.js"}}, ctx)
	if err != nil {
		t.Fatalf("inside: %v", err)
	}
	for _, tc := range []struct{ arg, want string }{
		{"${workspaceFolder}/../evil/server.js", "<workspace>/../evil/server.js"},
		{"/home/alice/src/app/../tools/mcp/server.js", "<workspace>/../tools/mcp/server.js"},
		{"~/../bob/x", "<home>/../bob/x"},
		{"<home>/a/../../b", "<home>/../b"},
		{"${workspaceFolder}/a/../tools/mcp/server.js", "<workspace>/tools/mcp/server.js"},
	} {
		got, err := LaunchID(Entry{Command: "node", Args: []string{tc.arg}}, ctx)
		if err != nil {
			t.Fatalf("%s: %v", tc.arg, err)
		}
		want := `{"args":["` + tc.want + `"],"cmd":"node","env_keys":[],"t":"stdio"}`
		if string(got.Canonical) != want {
			t.Errorf("%s\n got %s\nwant %s", tc.arg, got.Canonical, want)
		}
		if strings.Contains(tc.want, "..") && got.ID == inside.ID {
			t.Errorf("%s shares the identity of the in-workspace script", tc.arg)
		}
	}
}

// TestURLUserinfoInKeyValue: a URL password inside KEY=URL or --opt=URL tokens, and in
// the npx --registry option, is redacted before hashing, so rotating it keeps the identity.
// Deliberate deviation from mcpid_ref.py, which keeps these tokens verbatim.
func TestURLUserinfoInKeyValue(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		e       func(pw string) Entry
		want    string
		rotates bool
	}{
		{"KEY=URL", func(pw string) Entry {
			return Entry{Command: "server", Args: []string{"DATABASE_URL=postgres://u:" + pw + "@h.example.com/db"}}
		}, `{"args":["DATABASE_URL=postgres://u:<redacted>@h.example.com/db"],"cmd":"server","env_keys":[],"t":"stdio"}`, true},
		{"--opt=URL", func(pw string) Entry {
			return Entry{Command: "server", Args: []string{"--registry=https://u:" + pw + "@registry.example.com"}}
		}, `{"args":["--registry=https://u:<redacted>@registry.example.com"],"cmd":"server","env_keys":[],"t":"stdio"}`, true},
		{"npx --registry", func(pw string) Entry {
			return Entry{Command: "npx", Args: []string{"--registry", "https://u:" + pw + "@registry.example.com", "@acme/docs-mcp@1.4.2"}}
		}, `{"args":[],"cmd":"npx","env_keys":[],"launcher_args":["--registry=https://u:<redacted>@registry.example.com"],"pkg":"npm:@acme/docs-mcp@1.4.2","t":"stdio"}`, true},
		{"reference kept", func(string) Entry {
			return Entry{Command: "server", Args: []string{"DATABASE_URL=postgres://u:${DB_PW}@h.example.com/db"}}
		}, `{"args":["DATABASE_URL=postgres://u:${DB_PW}@h.example.com/db"],"cmd":"server","env_keys":[],"t":"stdio"}`, false},
	} {
		a, err := LaunchID(tc.e("first-pw"), Context{})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if string(a.Canonical) != tc.want {
			t.Errorf("%s\n got %s\nwant %s", tc.name, a.Canonical, tc.want)
		}
		if !tc.rotates {
			continue
		}
		b, err := LaunchID(tc.e("second-pw"), Context{})
		if err != nil {
			t.Fatalf("%s rotated: %v", tc.name, err)
		}
		if a.ID != b.ID || strings.Contains(string(a.Canonical), "first-pw") {
			t.Errorf("%s: rotating the URL password changed the identity or leaked it", tc.name)
		}
	}
}

// TestFailClosed: entries without a defined identity give an error and no identity.
func TestFailClosed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		e    Entry
		want error
	}{
		{"unknown transport", Entry{Transport: "grpc", URL: "https://mcp.example.com"}, ErrInvalidEntry},
		{"empty command", Entry{Transport: "stdio"}, ErrInvalidEntry},
		{"empty url", Entry{Transport: "http"}, ErrInvalidEntry},
		{"invalid utf-8", Entry{Command: "srv", Args: []string{"\xff"}}, ErrInvalidEntry},
		{"not known to be NFC", Entry{Command: "srv", Args: []string{"cafe\u0301"}}, ErrInvalidEntry},
		{"too many args", Entry{Command: "srv", Args: make([]string, maxArgs+1)}, ErrInvalidEntry},
		{"too long", Entry{Command: "srv", Args: []string{strings.Repeat("a", maxString+1)}}, ErrInvalidEntry},
	} {
		got, err := LaunchID(tc.e, Context{})
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
		if got.ID != "" || got.Canonical != nil {
			t.Errorf("%s: identity %q returned with an error", tc.name, got.ID)
		}
	}
}

// TestContextTooLong: a home or workspace over the string limit gives no identity, as an entry
// string does; one at the limit does.
func TestContextTooLong(t *testing.T) {
	t.Parallel()
	e := Entry{Command: "npx", Args: []string{"@acme/docs-mcp@1.4.2"}}
	atLimit := "/" + strings.Repeat("a", maxString-1)
	for _, tc := range []struct {
		name string
		c    Context
		want error
	}{
		{"home at the limit", Context{Home: atLimit}, nil},
		{"workspace at the limit", Context{Workspace: atLimit}, nil},
		{"home over the limit", Context{Home: atLimit + "a"}, ErrInvalidEntry},
		{"workspace over the limit", Context{Workspace: atLimit + "a"}, ErrInvalidEntry},
	} {
		got, err := LaunchID(e, tc.c)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
		if (got.ID == "") != (tc.want != nil) {
			t.Errorf("%s: identity %q with err %v", tc.name, got.ID, err)
		}
	}
}

// TestContextRootsFollowReference pins two released sl1 forms that mcpid_ref.py gives as well: the
// home "/" covers every absolute path, and a home that is not in NFC is compared as written, so an
// NFC path below it stays absolute. Another result would need a new algorithm version. Expected
// bytes and ids computed with docs/examples/mcpid/mcpid_ref.py. A home that is not valid UTF-8
// matches no entry string, so it gives the same result as an unrelated home.
func TestContextRootsFollowReference(t *testing.T) {
	t.Parallel()
	const (
		absolute   = `{"args":["/home/josé/x"],"cmd":"node","env_keys":[],"t":"stdio"}`
		absoluteID = "sl1:4ne3a2m7q9y2j9eqn93hhv7x38"
	)
	for _, tc := range []struct{ name, home, arg, want, id string }{
		{
			"home is the root directory", "/", "/usr/local/bin/x",
			`{"args":["<home>/usr/local/bin/x"],"cmd":"node","cmd_dir":"<home>/usr/local/bin","env_keys":[],"t":"stdio"}`,
			"sl1:h04sxd5vkzfksmm8s9mng7w7vs",
		},
		{"decomposed home", "/home/josé", "/home/josé/x", absolute, absoluteID},
		{"home is not UTF-8", "/home/jos\xe9", "/home/josé/x", absolute, absoluteID},
	} {
		got, err := LaunchID(Entry{Command: "/usr/local/bin/node", Args: []string{tc.arg}}, Context{Home: tc.home})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if string(got.Canonical) != tc.want || got.ID != tc.id {
			t.Errorf("%s\n got %s %s\nwant %s %s", tc.name, got.ID, got.Canonical, tc.id, tc.want)
		}
	}
}

// FuzzLaunchID: any entry gives an error or an sl1 identity over canonical JSON, and any string
// gives package coordinates that are pinned only by an exact version, commit or digest.
func FuzzLaunchID(f *testing.F) {
	f.Add("", "npx", "-y", "@acme/docs-mcp@1.4.2", "", "/ws")
	f.Add("http", "", "", "", "https://user:pw@mcp.example.com/v1/../mcp?a=1#x", "")
	f.Add("sse", "", "", "", "http://[::1]:80/", "")
	f.Add("", "cmd", "/c", "npx", "", "")
	f.Add("", "docker", "run", "-itv", "", "")
	f.Add("", "uvx", "--from", "a[b]==1", "", "")
	f.Add("", "dnx", "A@1.0", "--source", "", "")
	f.Add("http", "", "", "", "https://u:pw@${env:HOST}/mcp?token=x&a=%74oken", "")
	f.Add("", "npx", "git+https://example.com/acme/x#0123456789abcdef0123456789abcdef01234567", "@acme/x@^1.2.3", "", "")
	f.Add("", "uvx", "git+https://example.com/acme/x@main", "acme[b,a]===1.*", "", "")
	f.Add("", "docker", "run", "localhost:5000/acme/x:1@sha256:"+strings.Repeat("c", 64), "", "")
	for _, url := range uncredentialedURLs() {
		f.Add("http", "", "", "", url, "")
	}
	f.Fuzz(func(t *testing.T, transport, command, a1, a2, url, ws string) {
		for _, spec := range []string{a1, a2} {
			if msg := coordinateProblems(spec); msg != "" {
				t.Fatal(msg)
			}
		}
		if msg := urlProblem(canonicalURL, url); msg != "" {
			t.Fatal(msg)
		}
		got, err := LaunchID(Entry{Transport: transport, Command: command, Args: []string{a1, a2}, URL: url, EnvKeys: []string{a2}},
			Context{Home: "/home/alice", Workspace: ws})
		if err != nil {
			return
		}
		if !strings.HasPrefix(got.ID, "sl1:") || len(got.ID) != 30 {
			t.Fatalf("id %q", got.ID)
		}
		again, err := canon.Transform(got.Canonical)
		if err != nil || string(again) != string(got.Canonical) {
			t.Fatalf("canonical bytes are not canonical JSON: %v", err)
		}
	})
}
